use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};

unsafe extern "C" {
    fn signal(number: i32, handler: usize) -> usize;

    #[link_name = "signal"]
    fn on_signal(number: i32, handler: extern "C" fn(i32)) -> usize;
}

const DEFAULT_ACTION: usize = 0;
const IGNORE: usize = 1;
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SIGXFSZ: i32 = 25;

static ASKED: AtomicBool = AtomicBool::new(false);

type Wish = Box<dyn FnOnce(&str)>;

thread_local! {
    static LAST_WISH: RefCell<Option<Wish>> = const { RefCell::new(None) };
}

const MEANINGS: [(&str, &str); 16] = [
    ("Io(5)", "the disk reported a read or write error"),
    ("Io(12)", "the kernel is out of memory"),
    ("Io(13)", "a file of the node cannot be opened with this user's rights"),
    ("Io(17)", "a file that should be new exists already"),
    ("Io(23)", "the system has too many open files"),
    ("Io(24)", "too many open files: raise the limit (ulimit -n)"),
    ("Io(27)", "a file grew past the size this process may write (ulimit -f)"),
    ("Io(28)", "the disk is full"),
    ("Io(30)", "the file system is mounted read-only"),
    ("Io(2)", "a file of the node is missing"),
    ("Io(122)", "the disk quota is used up"),
    ("Io(98)", "another program uses that port"),
    ("Io(99)", "this machine does not have that address"),
    ("os error 28", "the disk is full"),
    ("os error 5)", "the disk reported a read or write error"),
    ("os error 24", "too many open files: raise the limit (ulimit -n)"),
];

pub fn explain(reason: &str) -> String {
    match MEANINGS.iter().find(|(code, _)| reason.contains(code)) {
        Some((_, meaning)) => format!("{}: {}. Nothing that was saved is lost: once this is put right, the next start goes on from the last saved block", reason, meaning),
        None => reason.to_string(),
    }
}

pub struct Console;

pub struct Line(std::io::StdoutLock<'static>);

impl Console {
    pub fn lock(&self) -> Line {
        Line(std::io::stdout().lock())
    }
}

impl std::io::Write for Line {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.write_all(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = self.0.flush();
        Ok(())
    }
}

pub fn say(line: &str) {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    let text = format!("{}\n", line);
    for descriptor in [2, 1] {
        let mut console = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(descriptor) });
        let _ = console.write_all(text.as_bytes());
    }
}

pub fn stop(reason: &str) -> ! {
    say(&format!("E\tstopped\t{}", explain(reason)));
    std::process::exit(1);
}

pub trait OrStop<T> {
    fn or_stop(self, what: &str) -> T;
}

impl<T, E: std::fmt::Debug> OrStop<T> for Result<T, E> {
    fn or_stop(self, what: &str) -> T {
        self.unwrap_or_else(|error| stop(&format!("{}: {:?}", what, error)))
    }
}

impl<T> OrStop<T> for Option<T> {
    fn or_stop(self, what: &str) -> T {
        self.unwrap_or_else(|| stop(what))
    }
}

extern "C" fn ask(number: i32) {
    ASKED.store(true, Ordering::Release);
    unsafe { signal(number, DEFAULT_ACTION) };
}

pub fn asked() -> bool {
    ASKED.load(Ordering::Acquire)
}

pub fn survive(wish: Wish) {
    LAST_WISH.with(|kept| *kept.borrow_mut() = Some(wish));
}

pub fn install() {
    std::panic::set_hook(Box::new(|info| {
        let text = match (info.payload().downcast_ref::<&str>(), info.payload().downcast_ref::<String>()) {
            (Some(text), _) => text.to_string(),
            (_, Some(text)) => text.clone(),
            _ => "unknown failure".to_string(),
        };
        let place = info.location().map(|at| format!("{}:{}", at.file().rsplit('/').next().unwrap_or(""), at.line())).unwrap_or_default();
        let reason = format!("{} ({})", text, place);
        let Some(wish) = LAST_WISH.try_with(|kept| kept.try_borrow_mut().ok().and_then(|mut kept| kept.take())).ok().flatten() else { stop(&reason) };
        wish(&reason);
        loop {
            std::thread::park();
        }
    }));
    unsafe {
        on_signal(SIGINT, ask);
        on_signal(SIGTERM, ask);
        signal(SIGXFSZ, IGNORE);
    }
}
