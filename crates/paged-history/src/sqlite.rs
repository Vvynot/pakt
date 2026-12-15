use std::cell::Cell;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::marker::PhantomData;
use std::path::Path;
use std::ptr;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[repr(C)]
struct Handle {
    _private: [u8; 0],
}

#[repr(C)]
struct Statement {
    _private: [u8; 0],
}

// Pull the SQLite amalgamation into the executable on Windows. Unix
// clients retain the system SQLite library and the same narrow FFI surface.
#[cfg(windows)]
use libsqlite3_sys as _;

#[cfg_attr(not(windows), link(name = "sqlite3"))]
extern "C" {
    fn sqlite3_open_v2(
        path: *const c_char,
        db: *mut *mut Handle,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_progress_handler(db: *mut Handle, instructions: c_int, callback: Option<unsafe extern "C" fn(*mut c_void) -> c_int>, data: *mut c_void);
    fn sqlite3_close(db: *mut Handle) -> c_int;
    fn sqlite3_db_config(db: *mut Handle, op: c_int, ...) -> c_int;
    fn sqlite3_errmsg(db: *mut Handle) -> *const c_char;
    fn sqlite3_exec(
        db: *mut Handle,
        sql: *const c_char,
        callback: *const c_void,
        arg: *const c_void,
        error: *const c_void,
    ) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut Handle,
        sql: *const c_char,
        len: c_int,
        stmt: *mut *mut Statement,
        tail: *const c_void,
    ) -> c_int;
    fn sqlite3_finalize(stmt: *mut Statement) -> c_int;
    fn sqlite3_reset(stmt: *mut Statement) -> c_int;
    fn sqlite3_clear_bindings(stmt: *mut Statement) -> c_int;
    fn sqlite3_step(stmt: *mut Statement) -> c_int;
    fn sqlite3_bind_null(stmt: *mut Statement, idx: c_int) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut Statement, idx: c_int, value: i64) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut Statement,
        idx: c_int,
        value: *const c_char,
        len: c_int,
        drop_value: *const c_void,
    ) -> c_int;
    fn sqlite3_bind_blob(
        stmt: *mut Statement,
        idx: c_int,
        value: *const c_void,
        len: c_int,
        drop_value: *const c_void,
    ) -> c_int;
    fn sqlite3_column_count(stmt: *mut Statement) -> c_int;
    fn sqlite3_column_type(stmt: *mut Statement, column: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut Statement, column: c_int) -> i64;
    fn sqlite3_column_bytes(stmt: *mut Statement, column: c_int) -> c_int;
    fn sqlite3_column_blob(stmt: *mut Statement, column: c_int) -> *const c_void;
    fn sqlite3_column_text(stmt: *mut Statement, column: c_int) -> *const u8;
}

const OK: i32 = 0;
const ROW: i32 = 100;
const DONE: i32 = 101;
const NULL: i32 = 5;
const READ_ONLY: i32 = 1;
const READ_WRITE: i32 = 2;
const CREATE: i32 = 4;
// SQLite copies input immediately when given the documented SQLITE_TRANSIENT sentinel.
const TRANSIENT: *const c_void = usize::MAX as *const c_void;

pub struct Db {
    handle: *mut Handle,
    progress_data: Cell<*mut c_void>,
}

// A SQLite handle is safe to move between threads as long as it is not shared concurrently.
// `progress_data` is only non-null while a `&self` borrow (`Reset` guard) is live on the stack.
unsafe impl Send for Db {}

pub struct Query<'a> {
    db: &'a Db,
    statement: *mut Statement,
}

pub struct Row<'a> {
    statement: *mut Statement,
    _query: PhantomData<&'a mut Statement>,
}

#[derive(Clone, Copy)]
pub enum Value<'a> {
    Null,
    Int(i64),
    Text(&'a str),
    Blob(&'a [u8]),
}

impl Db {
    pub fn open(path: &Path, write: bool, create: bool) -> Result<Self> {
        let path = crate::platform::path_to_sqlite_cstr(path)?;
        let mut handle = ptr::null_mut();
        let flags = if write { READ_WRITE } else { READ_ONLY } | if create { CREATE } else { 0 };
        let status = unsafe { sqlite3_open_v2(path.as_ptr(), &mut handle, flags, ptr::null()) };
        if handle.is_null() {
            return Err(format!("SQLite open failed ({status})").into());
        }
        let db = Self {
            handle,
            progress_data: Cell::new(ptr::null_mut()),
        };
        db.check(status)?;
        db.exec("PRAGMA busy_timeout=2000; PRAGMA mmap_size=0; PRAGMA cache_size=-4096; PRAGMA temp_store=FILE; PRAGMA temp.cache_size=-1024; PRAGMA trusted_schema=OFF;")?;
        Ok(db)
    }

    fn check(&self, status: i32) -> Result<()> {
        if status == OK {
            return Ok(());
        }
        let message = unsafe { CStr::from_ptr(sqlite3_errmsg(self.handle)) };
        Err(format!("SQLite {status}: {}", message.to_string_lossy()).into())
    }

    /// The caller owns this non-Sync connection for the duration of one
    /// aggregate. SQLite runs this callback synchronously on that thread.
    pub(crate) fn interruptible<T>(&self, cancelled: &std::sync::atomic::AtomicBool, run: impl FnOnce() -> Result<T>) -> Result<T> {
        use std::sync::atomic::{AtomicBool, Ordering};
        if cancelled.load(Ordering::Relaxed) { return Err("query cancelled".into()); }
        unsafe extern "C" fn progress(data: *mut c_void) -> c_int {
            let cancelled = unsafe { &*data.cast::<AtomicBool>() };
            i32::from(cancelled.load(Ordering::Relaxed))
        }
        struct Reset<'a> {
            db: &'a Db,
            prev: *mut c_void,
        }
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.db.progress_data.set(self.prev);
                if self.prev.is_null() {
                    unsafe { sqlite3_progress_handler(self.db.handle, 0, None, ptr::null_mut()) };
                } else {
                    unsafe { sqlite3_progress_handler(self.db.handle, 16384, Some(progress), self.prev) };
                }
            }
        }
        // The guard restores the previous callback on all paths (including panic)
        // before the borrowed cancellation flag can be released.
        let data = ptr::from_ref(cancelled).cast_mut().cast();
        let prev = self.progress_data.replace(data);
        unsafe { sqlite3_progress_handler(self.handle, 16384, Some(progress), data) };
        let _reset = Reset { db: self, prev };
        run()
    }

    /// Only for an unpublished, cancelled import about to be deleted with
    /// its WAL. Copying the WAL back into a disposable DB can take seconds.
    pub(crate) fn discard_on_close(&mut self) {
        const SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE: c_int = 1006;
        let mut enabled: c_int = 0;
        // SQLite's documented signature for this opcode is (int, int*).
        // On older libraries an unsupported option retains normal closing.
        unsafe {
            sqlite3_db_config(
                self.handle, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1 as c_int, ptr::addr_of_mut!(enabled),
            );
        }
    }

    pub fn exec(&self, sql: &str) -> Result<()> {
        let sql = CString::new(sql)?;
        self.check(unsafe {
            sqlite3_exec(self.handle, sql.as_ptr(), ptr::null(), ptr::null(), ptr::null())
        })
    }

    pub fn prepare(&self, sql: &str) -> Result<Query<'_>> {
        let sql = CString::new(sql)?;
        let mut statement = ptr::null_mut();
        self.check(unsafe {
            sqlite3_prepare_v2(self.handle, sql.as_ptr(), -1, &mut statement, ptr::null())
        })?;
        if statement.is_null() {
            return Err("empty SQLite statement".into());
        }
        Ok(Query {
            db: self,
            statement,
        })
    }

    pub fn transaction<T>(&self, write: bool, op: impl FnOnce() -> Result<T>) -> Result<T> {
        self.exec(if write { "BEGIN IMMEDIATE" } else { "BEGIN" })?;
        let result = op().and_then(|value| {
            self.exec("COMMIT")?;
            Ok(value)
        });
        if result.is_err() {
            let _ = self.exec("ROLLBACK");
        }
        result
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        unsafe { sqlite3_close(self.handle) };
    }
}

impl Query<'_> {
    pub fn bind(&mut self, values: &[Value<'_>]) -> Result<()> {
        // Per SQLite C API, `sqlite3_reset` returns the error code from the
        // most recent failed `sqlite3_step` (e.g., SQLITE_INTERRUPT or
        // SQLITE_BUSY) while still resetting the statement cleanly.
        unsafe { sqlite3_reset(self.statement) };
        self.db
            .check(unsafe { sqlite3_clear_bindings(self.statement) })?;
        for (index, value) in values.iter().enumerate() {
            let index = c_int::try_from(index + 1)?;
            let status = unsafe {
                match value {
                    Value::Null => sqlite3_bind_null(self.statement, index),
                    Value::Int(value) => sqlite3_bind_int64(self.statement, index, *value),
                    Value::Text(value) => sqlite3_bind_text(
                        self.statement,
                        index,
                        value.as_ptr().cast(),
                        c_int::try_from(value.len())?,
                        TRANSIENT,
                    ),
                    Value::Blob(value) => sqlite3_bind_blob(
                        self.statement,
                        index,
                        value.as_ptr().cast(),
                        c_int::try_from(value.len())?,
                        TRANSIENT,
                    ),
                }
            };
            self.db.check(status)?;
        }
        Ok(())
    }

    pub fn next(&mut self) -> Result<Option<Row<'_>>> {
        match unsafe { sqlite3_step(self.statement) } {
            ROW => Ok(Some(Row {
                statement: self.statement,
                _query: PhantomData,
            })),
            DONE => Ok(None),
            status => {
                self.db.check(status)?;
                Err("unexpected SQLite state".into())
            }
        }
    }

    pub fn execute(&mut self, values: &[Value<'_>]) -> Result<()> {
        self.bind(values)?;
        if self.next()?.is_some() {
            return Err("unexpected SQLite result row".into());
        }
        Ok(())
    }
}

impl Drop for Query<'_> {
    fn drop(&mut self) {
        unsafe { sqlite3_finalize(self.statement) };
    }
}

impl Row<'_> {
    fn check_column(&self, column: c_int) {
        assert!(column >= 0 && column < unsafe { sqlite3_column_count(self.statement) });
    }

    pub fn int_or_none(&self, column: c_int) -> Option<i64> {
        self.check_column(column);
        (unsafe { sqlite3_column_type(self.statement, column) } != NULL)
            .then(|| unsafe { sqlite3_column_int64(self.statement, column) })
    }

    pub fn int(&self, column: c_int) -> Result<i64> {
        self.int_or_none(column)
            .ok_or_else(|| "unexpected null SQLite integer".into())
    }

    pub fn blob_or_none(&self, column: c_int) -> Result<Option<Vec<u8>>> {
        self.check_column(column);
        if unsafe { sqlite3_column_type(self.statement, column) } == NULL {
            return Ok(None);
        }
        let bytes = unsafe { sqlite3_column_blob(self.statement, column) }.cast::<u8>();
        let len = usize::try_from(unsafe { sqlite3_column_bytes(self.statement, column) })?;
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        if bytes.is_null() {
            return Err("SQLite failed to read blob".into());
        }
        Ok(Some(
            unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec(),
        ))
    }

    pub fn blob(&self, column: c_int) -> Result<Vec<u8>> {
        self.blob_or_none(column)?
            .ok_or_else(|| "unexpected null SQLite blob".into())
    }

    pub fn text_or_none(&self, column: c_int) -> Result<Option<String>> {
        self.check_column(column);
        if unsafe { sqlite3_column_type(self.statement, column) } == NULL {
            return Ok(None);
        }
        let bytes = unsafe { sqlite3_column_text(self.statement, column) };
        if bytes.is_null() {
            return Err("SQLite failed to read text".into());
        }
        let len = usize::try_from(unsafe { sqlite3_column_bytes(self.statement, column) })?;
        let text = std::str::from_utf8(unsafe { std::slice::from_raw_parts(bytes, len) })?;
        Ok(Some(text.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    #[test]
    fn query_bind_reuses_statement_after_sqlite_interrupt_and_nested_cancel_restores() -> Result<()>
    {
        let db = Db::open(Path::new(":memory:"), true, true)?;
        let mut stmt = db.prepare(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < ?) \
             SELECT MAX(x) FROM cnt",
        )?;

        // Trigger SQLITE_INTERRUPT mid-query by flipping the cancellation flag
        // from a background thread while the recursive CTE steps.
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        let flipper = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(5));
            flag.store(true, Ordering::Relaxed);
        });
        let interrupted = db.interruptible(&cancelled, || {
            stmt.bind(&[Value::Int(50_000_000)])?;
            stmt.next().map(|_| ())
        });
        flipper.join().unwrap();
        assert!(
            interrupted.is_err(),
            "long CTE query should fail with SQLITE_INTERRUPT when cancelled"
        );

        // Reusing the SAME prepared statement via `bind` must succeed even though
        // `sqlite3_reset` returns the prior SQLITE_INTERRUPT error code.
        cancelled.store(false, Ordering::Relaxed);
        stmt.bind(&[Value::Int(10)])?;
        let row = stmt.next()?.expect("reused query should return a row");
        assert_eq!(row.int(0)?, 10);
        assert!(stmt.next()?.is_none());

        // Nested interruptible calls must restore the outer cancellation handler on exit.
        let outer = Arc::new(AtomicBool::new(false));
        let inner = AtomicBool::new(false);
        let outer_flag = Arc::clone(&outer);
        let res = db.interruptible(&outer, || {
            db.interruptible(&inner, || {
                stmt.bind(&[Value::Int(5)])?;
                assert_eq!(stmt.next()?.unwrap().int(0)?, 5);
                Ok(())
            })?;
            let t = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(5));
                outer_flag.store(true, Ordering::Relaxed);
            });
            let after_inner = (|| {
                stmt.bind(&[Value::Int(50_000_000)])?;
                stmt.next().map(|_| ())
            })();
            t.join().unwrap();
            after_inner
        });
        assert!(
            res.is_err(),
            "outer interruptible handler must remain active after nested call returns"
        );
        Ok(())
    }
}
