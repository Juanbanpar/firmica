//! Test peer for the pinned browser's mobile signing wire format.
use firmica_protocol::mobile::{MobileInvocation, SigningPayload};
use std::io::{self, BufRead};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut lines = io::stdin().lock().lines();
    let uri = lines.next().ok_or("missing invocation")??;
    let request = MobileInvocation::parse(&uri)?;
    let retrieved;
    let sign = match request.payload() {
        SigningPayload::Inline(sign) => sign,
        SigningPayload::Indirect(_) => {
            let body = lines.next().ok_or("missing indirect payload")??;
            retrieved = request.decode_retrieved(body.as_bytes())?;
            &retrieved
        }
    };
    let response = if sign.document() == b"cancel" {
        request.encode_cancellation()
    } else {
        request.encode_signature(b"synthetic certificate", sign.document())?
    };
    println!("{}", response.message());
    Ok(())
}
