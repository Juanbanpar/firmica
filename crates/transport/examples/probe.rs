//! Headless conformance peer. Delayed cancellation exercises AutoScript result polling.
use firmica_protocol::{
    signing::{
        BatchItemResult, BatchItemStatus, BatchRequest, BatchResponse, LoadRequest, LoadResponse,
        RequestError, SaveRequest, SelectCertRequest, SelectCertResponse, SignAndSaveRequest,
        SignRequest, SignResponse,
    },
    Operation, ProtocolRequest, WebSocketBootstrap,
};
use firmica_transport::{load_tls, Decision, Server};
use std::{fs, path::Path, time::Duration};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        return Err("usage: probe CERT KEY ORIGIN URI".into());
    }
    let request = ProtocolRequest::parse(&args[4])?;
    let bootstrap = WebSocketBootstrap::from_request(&request)?;
    let tls = load_tls(Path::new(&args[1]), Path::new(&args[2]))?;
    let server = Server::bind(bootstrap, tls, args[3].clone()).await?;
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<firmica_transport::PendingRequest>(1);
    tokio::spawn(async move {
        while let Some(pending) = receiver.recv().await {
            let decision = match pending.request.operation {
                Operation::Sign => match SignRequest::decode(&pending.request) {
                    Ok(_) => Decision::Reject,
                    Err(RequestError::Unsupported) => Decision::Unsupported,
                    Err(RequestError::Invalid) => Decision::InvalidParameters,
                },
                Operation::Cosign | Operation::Countersign => {
                    match SignRequest::decode(&pending.request) {
                        Ok(req) => match std::env::var_os("FIRMICA_PROBE_CERT_DER") {
                            Some(path) => match fs::read(path)
                                .ok()
                                .and_then(|der| SignResponse::new(&der, req.document()).ok())
                            {
                                Some(response) => Decision::Signed(response),
                                None => Decision::Failed,
                            },
                            None => Decision::Reject,
                        },
                        Err(RequestError::Unsupported) => Decision::Unsupported,
                        Err(RequestError::Invalid) => Decision::InvalidParameters,
                    }
                }
                Operation::SignAndSave => match SignAndSaveRequest::decode(&pending.request) {
                    Ok(req) => match std::env::var_os("FIRMICA_PROBE_CERT_DER") {
                        Some(path) => match fs::read(path)
                            .ok()
                            .and_then(|der| SignResponse::new(&der, req.sign().document()).ok())
                        {
                            Some(response) => Decision::Signed(response),
                            None => Decision::Failed,
                        },
                        None => Decision::Reject,
                    },
                    Err(RequestError::Unsupported) => Decision::Unsupported,
                    Err(RequestError::Invalid) => Decision::InvalidParameters,
                },
                Operation::Save => match SaveRequest::decode(&pending.request) {
                    Ok(_) => {
                        if std::env::var_os("FIRMICA_PROBE_APPROVE_SAVE").is_some() {
                            Decision::Saved
                        } else {
                            Decision::Reject
                        }
                    }
                    Err(RequestError::Unsupported) => Decision::Unsupported,
                    Err(RequestError::Invalid) => Decision::InvalidParameters,
                },
                Operation::Load => match LoadRequest::decode(&pending.request) {
                    Ok(req) => {
                        if std::env::var_os("FIRMICA_PROBE_APPROVE_LOAD").is_some() {
                            let files: &[(&str, &[u8])] = if req.multiload() {
                                &[("alpha.pdf", b"first"), ("beta.xml", b"second")]
                            } else {
                                &[("single.pdf", b"only-one")]
                            };
                            match LoadResponse::new(files, req.multiload()) {
                                Ok(response) => Decision::Loaded(response),
                                Err(_) => Decision::Failed,
                            }
                        } else {
                            Decision::Reject
                        }
                    }
                    Err(RequestError::Unsupported) => Decision::Unsupported,
                    Err(RequestError::Invalid) => Decision::InvalidParameters,
                },
                Operation::Batch => match BatchRequest::decode(&pending.request) {
                    Ok(req) => match std::env::var_os("FIRMICA_PROBE_CERT_DER") {
                        Some(path) => match fs::read(path).ok().and_then(|der| {
                            if let Some(remote) = req.remote() {
                                let payload = match remote.format() {
                                    firmica_protocol::signing::RemoteBatchFormat::Json => {
                                        let signs: Vec<String> = remote
                                            .items()
                                            .iter()
                                            .map(|item| {
                                                format!(
                                                    "{{\"id\":\"{}\",\"result\":\"DONE_AND_SAVED\"}}",
                                                    item.id
                                                )
                                            })
                                            .collect();
                                        format!("{{\"signs\":[{}]}}", signs.join(","))
                                    }
                                    firmica_protocol::signing::RemoteBatchFormat::Xml => {
                                        let signs: String = remote
                                            .items()
                                            .iter()
                                            .map(|item| {
                                                format!(
                                                    "<sign id=\"{}\"><result>OK</result></sign>",
                                                    item.id
                                                )
                                            })
                                            .collect();
                                        format!("<signs>{signs}</signs>")
                                    }
                                };
                                BatchResponse::from_raw_triphase(
                                    payload.as_bytes(),
                                    req.need_cert().then_some(der.as_slice()),
                                )
                                .ok()
                            } else {
                                let results: Vec<BatchItemResult> = req
                                    .items()
                                    .iter()
                                    .map(|item| BatchItemResult {
                                        id: item.id().to_owned(),
                                        status: BatchItemStatus::DoneAndSaved,
                                        signature: Some(item.document().to_vec()),
                                        description: None,
                                    })
                                    .collect();
                                BatchResponse::new(
                                    &results,
                                    req.need_cert().then_some(der.as_slice()),
                                )
                                .ok()
                            }
                        }) {
                            Some(response) => Decision::Batched(response),
                            None => Decision::Failed,
                        },
                        None => Decision::Reject,
                    },
                    Err(RequestError::Unsupported) => Decision::Unsupported,
                    Err(RequestError::Invalid) => Decision::InvalidParameters,
                },
                Operation::SelectCert => match SelectCertRequest::decode(&pending.request) {
                    Ok(_) => match std::env::var_os("FIRMICA_PROBE_CERT_DER") {
                        Some(path) => match fs::read(path)
                            .ok()
                            .and_then(|der| SelectCertResponse::new(&der).ok())
                        {
                            Some(response) => Decision::SelectedCertificate(response),
                            None => Decision::Failed,
                        },
                        None => Decision::Reject,
                    },
                    Err(RequestError::Unsupported) => Decision::Unsupported,
                    Err(RequestError::Invalid) => Decision::InvalidParameters,
                },
                _ => Decision::Unsupported,
            };
            // Hold the operation long enough to require at least one getresult query.
            tokio::time::sleep(Duration::from_millis(2500)).await;
            let _ = pending.reply.send(decision);
        }
    });
    println!("READY");
    server.run(sender).await?;
    Ok(())
}
