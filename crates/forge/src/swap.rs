use std::sync::{Arc, RwLock};

use crate::engine::Engine;

pub struct Forge {
    engine: RwLock<Arc<Engine>>,
}

impl Forge {
    pub fn new(bytes: usize, threshold: u16) -> Option<Forge> {
        Some(Forge { engine: RwLock::new(Arc::new(Engine::new(bytes, threshold)?)) })
    }

    pub fn engine(&self) -> Option<Arc<Engine>> {
        match self.engine.read() {
            Ok(engine) => Some(Arc::clone(&engine)),
            Err(_) => None,
        }
    }

    pub fn work(&self) {
        let mut retired: Vec<Arc<Engine>> = Vec::new();
        while let Some(engine) = self.engine() {
            if !engine.help(&mut retired) {
                return;
            }
            match (engine.heir(), self.engine.write()) {
                (Some(next), Ok(mut held)) => *held = Arc::new(next),
                _ => return engine.dismiss(),
            }
            retired.push(engine);
        }
    }
}
