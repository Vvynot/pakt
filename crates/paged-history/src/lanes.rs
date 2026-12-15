//! Bounded catalog for the shared time tracks. It uses the captured name or
//! the exact process key. A PID from one role never inherits another name.
use super::{Criteria, TimeConstraint};
use crate::{
    sqlite::{Result, Value},
    workbench::{LocalHistory, Query},
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;

pub const PAGE_SIZE: usize = 128;
pub const MAX_PAGE: u32 = 100_000;
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct List {
    pub by_pid: bool,
    pub page: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Lane {
    pub effective: bool,
    pub name: Option<String>,
    pub pid: Option<i32>,
    pub frames: u64,
    pub bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub rows: Vec<Lane>,
    pub more: bool,
}
impl Catalog {
    pub fn valid(&self, request: List, through: u64) -> bool {
        let mut unique = std::collections::HashSet::new();
        self.rows.len() <= PAGE_SIZE
            && (!self.more || self.rows.len() == PAGE_SIZE)
            && self.rows.iter().all(|row| {
                row.frames > 0
                    && row.frames <= through
                    && row.bytes <= row.frames.saturating_mul(u32::MAX.into())
                    && row
                        .name
                        .as_ref()
                        .is_none_or(|n| n.len() <= 256 && !n.trim().is_empty() && !n.contains('\0'))
                    && (row.pid.is_some() || row.name.is_some())
                    && (request.by_pid || !row.effective && row.pid.is_none())
                    && unique.insert((row.effective, row.name.as_deref(), row.pid))
            })
    }
}

impl LocalHistory {
    pub fn lanes(&self, q: Query<'_>, request: List, cancel: &AtomicBool) -> Result<Catalog> {
        if request.page > MAX_PAGE || q.from >= q.to {
            return Err("invalid catalog page or range".into());
        }
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("track query canceled".into());
        }
        self.snapshot(|s|s.db.interruptible(cancel,||{
            let c=Criteria::query(s.db,q.filter(),q.section,s.ceiling,TimeConstraint::Timed{from:q.from,to:q.to})?;
            if c.empty_short_circuit{return Ok(Catalog::default())}
            // Ordinary PCAP has no frame_extra rows at all. Do not visit
            // millions of frames to discover an empty list.
            if s.db.prepare("SELECT 1 FROM frame_extra LIMIT 1")?.next()?.is_none(){
                return Ok(Catalog::default())
            }
            let owner=|role:&str,effective:i64|{
                let pid=if request.by_pid{format!("e.{role}_pid")}else{"NULL".into()};
                let name=format!("e.{role}_name");
                let valid=format!("({name} IS NOT NULL AND length(trim({name}))>0 AND length(CAST({name} AS BLOB))<=256 AND instr({name},char(0))=0)");
                let guard=if request.by_pid{format!("({valid} OR ({name} IS NULL AND {pid} IS NOT NULL))")}else{valid};
                // A distinct effective identity is useful. If it is always
                // identical to the primary identity, suppress that duplicate.
                let distinct=if effective!=0{" HAVING MAX(e.process_pid IS NOT e.effective_pid OR e.process_name IS NOT e.effective_name)=1"}else{""};
                format!("SELECT {effective} AS role, {name} AS name, {pid} AS pid, COUNT(*) AS n, SUM(frames.original_len) AS size
                    FROM {} INNER JOIN frame_extra e ON e.id=frames.id WHERE ({}) AND {guard}
                    GROUP BY 2,3 {distinct}",c.table,c.clause)
            };
            let mut sql=owner("process",0);
            let mut bindings=c.bind_values();
            if request.by_pid {
                sql.push_str(" UNION ALL ");
                sql.push_str(&owner("effective",1));
                bindings.extend(c.bind_values());
            }
            sql.push_str(" ORDER BY size DESC,n DESC,name ASC,pid ASC,role ASC LIMIT ? OFFSET ?");
            bindings.push(Value::Int((PAGE_SIZE+1) as i64));
            bindings.push(Value::Int(i64::from(request.page)*PAGE_SIZE as i64));
            let mut stmt=s.db.prepare(&sql)?;
            stmt.bind(&bindings)?;
            let mut result=Catalog::default();
            while let Some(row)=stmt.next()? {
                if result.rows.len()==PAGE_SIZE{result.more=true;break}
                result.rows.push(Lane{
                    effective:row.int(0)?!=0,name:row.text_or_none(1)?,pid:row.int_or_none(2).map(i32::try_from).transpose()?,
                    frames:u64::try_from(row.int(3)?)?,bytes:u64::try_from(row.int(4)?)?
                });
            }
            Ok(result)
        }))
    }
}
