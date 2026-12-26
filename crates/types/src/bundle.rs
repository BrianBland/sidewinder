use std::sync::Arc;

#[derive(Clone, Default)]
pub struct Bundle {
    bytes: Arc<Vec<u8>>,
    spans: Arc<Vec<(usize, usize)>>,
}

impl Bundle {
    pub fn new(bytes: Arc<Vec<u8>>, spans: Vec<(usize, usize)>) -> Bundle {
        Bundle { bytes, spans: Arc::new(spans) }
    }

    pub fn gather<'a>(raws: impl IntoIterator<Item = &'a [u8]>) -> Bundle {
        let mut bytes: Vec<u8> = Vec::new();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for raw in raws {
            spans.push((bytes.len(), bytes.len() + raw.len()));
            bytes.extend_from_slice(raw);
        }
        Bundle::new(Arc::new(bytes), spans)
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    pub fn raw(&self, index: usize) -> &[u8] {
        match self.spans.get(index) {
            Some((start, end)) => self.bytes.get(*start..*end).unwrap_or(&[]),
            None => &[],
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.spans.iter().map(|(start, end)| self.bytes.get(*start..*end).unwrap_or(&[]))
    }

    pub fn weight(&self) -> usize {
        let mut total = 0usize;
        for (start, end) in self.spans.iter() {
            total = total.saturating_add(end.saturating_sub(*start));
        }
        total
    }
}
