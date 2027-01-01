use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

pub struct Worker {
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

pub fn spawn(name: &str, body: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, String> {
    std::thread::Builder::new().name(String::from(name)).spawn(body).map_err(|error| format!("the thread {}: {}", name, error))
}

impl Worker {
    pub fn start(name: &str, body: impl FnOnce(&AtomicBool) + Send + 'static) -> Result<Worker, String> {
        let stopping = Arc::new(AtomicBool::new(false));
        let told = Arc::clone(&stopping);
        Ok(Worker { stopping, thread: Some(spawn(name, move || body(&told))?) })
    }

    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Clone, Copy)]
pub enum Hands {
    #[cfg(test)]
    Here,
    Threads(usize),
}

pub type Bench<Job> = Box<dyn FnMut(Job) -> bool + Send>;

pub fn next<Job>(line: &Mutex<Receiver<Job>>) -> Option<Job> {
    line.lock().ok()?.recv().ok()
}

pub fn bench<Job: Send + 'static, Done: Send + 'static, Work: FnMut(Job) -> Done + Send + 'static>(name: &str, hands: Hands, done: &Sender<Done>, hire: impl Fn() -> Work) -> Result<Bench<Job>, String> {
    let (jobs, line) = channel();
    let line = Arc::new(Mutex::new(line));
    let count = match hands {
        #[cfg(test)]
        Hands::Here => {
            let (mut work, done) = (hire(), done.clone());
            return Ok(Box::new(move |job| done.send(work(job)).is_ok()));
        }
        Hands::Threads(count) => count,
    };
    for number in 0..count {
        let (mut work, line, done) = (hire(), Arc::clone(&line), done.clone());
        let _ = spawn(&format!("{}-{}", name, number), move || {
            while let Some(job) = next(&line) {
                if done.send(work(job)).is_err() {
                    return;
                }
            }
        })?;
    }
    Ok(Box::new(move |job| jobs.send(job).is_ok()))
}
