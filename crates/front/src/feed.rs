use std::sync::Arc;
use std::sync::OnceLock;

pub struct Node<T> {
    value: Option<T>,
    next: OnceLock<Arc<Node<T>>>,
}

impl<T> Node<T> {
    pub fn value(&self) -> Option<&T> {
        self.value.as_ref()
    }
}

pub struct Writer<T> {
    tail: Arc<Node<T>>,
}

pub struct Reader<T> {
    at: Arc<Node<T>>,
}

pub fn feed<T>() -> (Writer<T>, Reader<T>) {
    let root = Arc::new(Node { value: None, next: OnceLock::new() });
    (Writer { tail: root.clone() }, Reader { at: root })
}

impl<T> Writer<T> {
    pub fn push(&mut self, value: T) {
        let node = Arc::new(Node { value: Some(value), next: OnceLock::new() });
        let _ = self.tail.next.set(node.clone());
        self.tail = node;
    }
}

impl<T> Reader<T> {
    pub fn fork(&self) -> Reader<T> {
        Reader { at: self.at.clone() }
    }

    pub fn advance(&mut self) -> Option<Arc<Node<T>>> {
        let next = match self.at.next.get() {
            Some(next) => next.clone(),
            None => return None,
        };
        self.at = next.clone();
        Some(next)
    }
}

impl<T> Drop for Reader<T> {
    fn drop(&mut self) {
        while self.advance().is_some() {}
    }
}
