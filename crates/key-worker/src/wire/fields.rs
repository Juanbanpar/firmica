use crate::WorkerError;

pub(super) fn put(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WorkerError> {
    output.extend_from_slice(
        &u32::try_from(bytes.len())
            .map_err(|_| WorkerError::Protocol)?
            .to_be_bytes(),
    );
    output.extend_from_slice(bytes);
    Ok(())
}

pub(super) struct Decoder<'a>(pub(super) &'a [u8]);
impl<'a> Decoder<'a> {
    pub(super) fn byte(&mut self) -> Result<u8, WorkerError> {
        let (value, tail) = self.0.split_first().ok_or(WorkerError::Protocol)?;
        self.0 = tail;
        Ok(*value)
    }
    pub(super) fn blob(&mut self, maximum: usize) -> Result<&'a [u8], WorkerError> {
        let header: [u8; 4] = self
            .0
            .get(..4)
            .ok_or(WorkerError::Protocol)?
            .try_into()
            .map_err(|_| WorkerError::Protocol)?;
        let length = u32::from_be_bytes(header) as usize;
        self.0 = &self.0[4..];
        if length > maximum {
            return Err(WorkerError::Protocol);
        }
        let value = self.0.get(..length).ok_or(WorkerError::Protocol)?;
        self.0 = &self.0[length..];
        Ok(value)
    }
    pub(super) fn end(&self) -> Result<(), WorkerError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WorkerError::Protocol)
        }
    }
}
