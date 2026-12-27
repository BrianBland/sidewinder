use crate::cidx::IndexFile;
use crate::io::Error;
pub use ::record::directory::Directory;

pub fn load(directory: &mut Directory, index: &IndexFile, first: u64, end: u64) -> Result<bool, Error> {
    let mut fits = true;
    index.each(|tag, offset| {
        if offset >= first && offset < end {
            fits = fits && directory.insert(tag, offset);
        }
    })?;
    Ok(fits)
}
