//! Opt-in native integration test. A private, generated PCAPNG replaces
//! the privileged capture source. Window launch, IPC, indexing, publication,
//! resume and final saved bytes exercise the normal application code.
use super::*;
use crate::local_viewport::{ActiveRecording, ActiveWindow};
use protocol_analyzer_core::{FileCaptureStream, SourceMetadata};
use std::{
    fs::File,
    io::{BufReader, Read, Write},
    path::PathBuf,
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

type Event = Result<(Arc<ActiveRecording>, ActiveWindow), String>;
pub(super) struct Exercise {
    rx: mpsc::Receiver<Event>,
    start: Instant,
    hidden: Option<Instant>,
    at_hide: u64,
    reopened: bool,
    finishing: bool,
    complete: bool,
    settle: Option<Instant>,
}

struct Spool {
    file: File,
    copy: File,
}
impl Read for Spool {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(data)?;
        self.copy.write_all(&data[..n])?;
        Ok(n)
    }
}
fn run(
    root: PathBuf,
    id: crate::remote::feed::SourceId,
    stream: (Arc<crate::platform::pktap::Recording>, File),
    tx: &mpsc::SyncSender<Event>,
) -> Result<(), String> {
    let (temporary, writer) = stream;
    let copy = writer.try_clone().map_err(|e| e.to_string())?;
    let (recording, mut index) = ActiveRecording::prepare(
        temporary,
        writer,
        id,
        SourceMetadata {
            backend: "Generated PCAPNG".into(),
            interface: Some("menu-qa".into()),
            clock: None,
        },
    )?;
    let file = File::open(root.join("fixture.pcapng")).map_err(|e| e.to_string())?;
    let mut stream =
        FileCaptureStream::new(BufReader::with_capacity(128 * 1024, Spool { file, copy }))
            .map_err(|e| e.to_string())?;
    let began = Instant::now();
    let mut blocks = 0;
    loop {
        let mut batch = Vec::with_capacity(2500);
        let mut bytes = 0;
        while batch.len() < 2500 {
            let Some(frame) = stream.next_frame().map_err(|e| e.to_string())? else {
                break;
            };
            bytes += u64::from(frame.observation.original_len);
            batch.push(frame);
        }
        if batch.is_empty() {
            break;
        }
        let prefix = index.commit(batch).map_err(|e| e.to_string())?;
        recording.account([0, 0, bytes]);
        tx.send(Ok((recording.clone(), ActiveWindow::new(prefix)?)))
            .map_err(|_| "reader exited")?;
        blocks += 1;
        std::thread::sleep(
            (began + Duration::from_millis(200 * blocks)).saturating_duration_since(Instant::now()),
        );
    }
    let prefix = index
        .finish(&stream.metadata().ok_or("missing metadata")?)
        .map_err(|e| e.to_string())?;
    tx.send(Ok((recording, ActiveWindow::new(prefix)?)))
        .map_err(|_| "reader exited".to_owned())
}
impl Exercise {
    pub(super) fn start(recorder: &mut Recorder) -> io::Result<Option<Self>> {
        let Some(dir) = std::env::var_os("PROTOCOL_ANALYZER_QA_RESIDENT_DIR") else {
            return Ok(None);
        };
        let root = PathBuf::from(dir);
        if !root.is_absolute()
            || std::env::var_os("HOME").as_deref() != Some(root.as_os_str())
            || !root.join("fixture.pcapng").is_file()
        {
            return Err(io::Error::other("private QA home required"));
        }
        recorder.state = Snapshot {
            session: "lab-foreground".into(),
            interface: "menu-qa".into(),
            phase: Phase::Live,
            ..Default::default()
        };
        let stream = recorder.prepare_fixture(&root)?;
        let id = recorder.state.id();
        let (tx, rx) = mpsc::sync_channel(2);
        std::thread::Builder::new()
            .name("menu-fixture".into())
            .spawn(move || {
                if let Err(e) = run(root, id, stream, &tx) {
                    let _ = tx.send(Err(e));
                }
            })?;
        eprintln!("MENU_CHECK start menu_pid={}", std::process::id());
        Ok(Some(Self {
            rx,
            start: Instant::now(),
            hidden: None,
            at_hide: 0,
            reopened: false,
            finishing: false,
            complete: false,
            settle: None,
        }))
    }
    pub(super) fn tick(&mut self, shell: &mut Shell) -> Result<(), String> {
        if self.start.elapsed() > Duration::from_secs(135) {
            return Err("menu exercise timed out".into());
        }
        let r = &mut shell.service;
        while let Ok(ev) = self.rx.try_recv() {
            let (recording, window) = ev?;
            self.complete = window.prefix.is_finished();
            r.publish(recording, window)?;
        }
        let count = r.state.publication.as_ref().map_or(0, |p| p.frames);
        if self.finishing {
            if let Some(error) = r.state.save_error.as_ref() {
                return Err(error.clone());
            }
            if r.state.saved.is_some() && shell.window.is_none() {
                eprintln!(
                    "MENU_CHECK closed saved=true frames={count} marks={}",
                    r.state.markers.len()
                );
            }
            return Ok(());
        }
        if self.hidden.is_none() && shell.window.is_none() {
            if r.state.resume.is_none() {
                return Err("first viewer closed before detach".into());
            }
            self.at_hide = count;
            self.hidden = Some(Instant::now());
            eprintln!("MENU_CHECK hidden frames={count}");
        }
        if let Some(hidden) = self.hidden {
            if !self.reopened && hidden.elapsed() > Duration::from_secs(16) {
                if count <= self.at_hide {
                    return Err("readers gone and writer frozen".into());
                }
                r.command(Command::Mark);
                self.reopened = true;
                eprintln!("MENU_CHECK background frames={count}");
                shell.show(false);
                return Ok(());
            }
        }
        if self.reopened && self.complete && r.state.markers.len() >= 2 {
            if std::env::var_os("PROTOCOL_ANALYZER_QA_VIEW").is_some() {
                if self
                    .settle
                    .get_or_insert_with(|| {
                        eprintln!("MENU_CHECK sealed frames={count}");
                        Instant::now()
                    })
                    .elapsed()
                    < Duration::from_secs(10)
                {
                    return Ok(());
                }
            }
            self.finishing = true;
            r.state.phase = Phase::Idle;
            eprintln!(
                "MENU_CHECK finishing frames={count} marks={}",
                r.state.markers.len()
            );
            r.command(Command::Quit);
        }
        Ok(())
    }
}
