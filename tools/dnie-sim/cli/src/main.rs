//! Unified CLI for the reusable multi-interface Spanish DNIe 3.0 / 4.0 simulator.

use clap::{Parser, Subcommand};
use dnie_sim_core::{
    init_card_bundle, send_control_command, spawn_ca_http_server, spawn_control_server, CardConfig,
    ControlRequest, FaultMode, KeySlot, Preset, RevocationReason, TraceConfig, TraceSink,
    VirtualCard,
};
use dnie_sim_vpcd::{
    connect_and_serve, run_nfc_bridge, ApduProfile, Iso7816Card, NfcFraming,
    DEFAULT_NFC_BRIDGE_PORT, DEFAULT_VPCD_PORT,
};
use std::{fs, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(
    name = "dnie-sim",
    version,
    about = "Reusable Spanish DNIe 3.0/4.0 smart-card simulator (PKCS#11 & vsmartcard vpcd/PC/SC)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a persistent synthetic DNIe card bundle (card.toml + PEM keys/certs)
    /// that can be shared across PKCS#11 and vpcd/PC/SC interfaces.
    Init {
        /// Target output directory for card.toml and synthetic PEM files.
        #[arg(long)]
        dir: PathBuf,
        /// Built-in preset profile.
        #[arg(long, default_value = "dnie30-rsa2048")]
        profile: String,
        /// User PIN (4..=16 ASCII characters).
        #[arg(long, default_value = "12345678")]
        pin: String,
        /// 6-digit contactless CAN (Card Access Number) for NFC PACE.
        #[arg(long, default_value = "123456")]
        can: String,
        /// Synthetic citizen given name.
        #[arg(long)]
        given_name: Option<String>,
        /// Synthetic citizen surnames.
        #[arg(long)]
        surname: Option<String>,
        /// Synthetic IDCES subject serial number.
        #[arg(long)]
        idces: Option<String>,
        /// Optional deterministic seed for reproducible certificate serial numbers.
        #[arg(long)]
        seed: Option<u64>,
    },
    /// Export the synthetic Root CA + Sub-CA chain PEM (or ICAO 9303 CSCA with `--csca`).
    ExportCa {
        /// Optional path to a saved card.toml / card.json config.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Export the synthetic ICAO 9303 Country Signing CA (`CSCA ESPANA TEST`) instead of the DGP CA.
        #[arg(long)]
        csca: bool,
        /// Output PEM file path.
        #[arg(long)]
        out: PathBuf,
    },
    /// Run the virtual ISO 7816-4 + PKCS#15 smart card connected to vsmartcard's vpcd TCP socket.
    Vpcd {
        /// vpcd host address.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// vpcd TCP port (slot 0 = 35963).
        #[arg(long, default_value_t = DEFAULT_VPCD_PORT)]
        port: u16,
        /// Optional path to a card.toml / card.json config file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Built-in preset when --config is omitted.
        #[arg(long, default_value = "dnie30-rsa2048")]
        profile: String,
        /// APDU presentation profile (`isoapplet-pkcs15`, `dnie-cwa14890`, `dnie-nfc-pace`, or `dnie-raw`).
        #[arg(long, default_value = "isoapplet-pkcs15")]
        apdu_profile: String,
        /// Optional loopback TCP port for live fault-injection control (`dnie-sim ctl`).
        #[arg(long)]
        control_port: Option<u16>,
        /// Optional loopback HTTP port for live CRL (`/crls/dnie-test.crl`) & OCSP (`/ocsp`).
        #[arg(long)]
        ca_server_port: Option<u16>,
        /// Optional path to write the ephemeral synthetic CWA-14890 test CVCA keyset JSON.
        #[arg(long)]
        export_cwa_keyset: Option<PathBuf>,
        /// Enable PIN-pad protected authentication path.
        #[arg(long)]
        pin_pad: bool,
        /// Print redacted APDU protocol traces to stderr.
        #[arg(long)]
        trace: bool,
        /// Append structured JSONL APDU traces to a file.
        #[arg(long)]
        trace_json: Option<PathBuf>,
        /// Include raw PIN/PUK bytes in trace output (test environments only).
        #[arg(long)]
        trace_secrets: bool,
    },
    /// Run the virtual contactless NFC / IsoDep APDU bridge server (TCP length-prefixed or JSON-lines).
    NfcBridge {
        /// Loopback listen address (`host:port`).
        #[arg(long, default_value_t = format!("127.0.0.1:{DEFAULT_NFC_BRIDGE_PORT}"))]
        listen: String,
        /// Optional path to a card.toml / card.json config file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Built-in preset when --config is omitted.
        #[arg(long, default_value = "dnie40-pace-nfc")]
        profile: String,
        /// Wire framing (`length-prefixed` or `json`).
        #[arg(long, default_value = "length-prefixed")]
        framing: String,
        /// Optional loopback TCP port for live fault-injection control (`dnie-sim ctl`).
        #[arg(long)]
        control_port: Option<u16>,
        /// Optional loopback HTTP port for live CRL & OCSP serving.
        #[arg(long)]
        ca_server_port: Option<u16>,
        /// Print redacted APDU protocol traces to stderr.
        #[arg(long)]
        trace: bool,
        /// Append structured JSONL APDU traces to a file.
        #[arg(long)]
        trace_json: Option<PathBuf>,
        /// Include raw PIN/PUK bytes in trace output (test environments only).
        #[arg(long)]
        trace_secrets: bool,
    },
    /// Run a standalone loopback HTTP RFC 5280 CRL + RFC 6960 OCSP responder (`127.0.0.1`).
    CaServer {
        /// Loopback TCP port (default `18080`, matching `dnie30-revoked` CDP/AIA URLs).
        #[arg(long, default_value_t = 18080)]
        port: u16,
        /// Optional path to a card.toml / card.json config file (must include `sub-ca-key.pem`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Built-in preset when --config is omitted.
        #[arg(long, default_value = "dnie30-revoked")]
        profile: String,
        /// Optional loopback TCP port for live `dnie-sim ctl revoke/unrevoke`.
        #[arg(long)]
        control_port: Option<u16>,
    },
    /// Send a live control or fault-injection command to a running PKCS#11 or vpcd simulator.
    Ctl {
        /// Loopback control address (e.g. `127.0.0.1:35999`).
        #[arg(long, default_value = "127.0.0.1:35999")]
        addr: String,
        #[command(subcommand)]
        action: CtlAction,
    },
}

#[derive(Subcommand)]
enum CtlAction {
    /// Print current virtual card status as JSON.
    Status,
    /// Insert the virtual card into the slot.
    Insert,
    /// Remove the virtual card from the slot (hot-unplug).
    Remove,
    /// Enable or disable PIN-pad mode (`CKF_PROTECTED_AUTHENTICATION_PATH`).
    PinPad {
        /// `on` or `off`.
        mode: String,
    },
    /// Enable or disable `CKA_ALWAYS_AUTHENTICATE` / `userConsent` on `CertFirma`.
    AlwaysAuth {
        /// `on` or `off`.
        mode: String,
    },
    /// Reset PIN retries to max and clear lockout.
    ResetPin,
    /// Lock the user PIN immediately (`retries = 0`).
    LockPin,
    /// Set fault-injection mode (`none`, `corrupt-sig`, `remove-on-sign`, `general-error`, or `delay:<ms>`).
    Fault {
        /// Fault specification.
        spec: String,
    },
    /// Hot-swap the virtual card to another built-in preset.
    SwitchProfile {
        /// Preset name (`dnie30-rsa2048`, `dnie40-rsa3072`, `dnie40-ecdsa-p256`, `dnie40-ecdsa-p384`, `expired-sign-cert`, `pin-pad-reader`).
        preset: String,
    },
    /// Revoke a certificate slot (`sign` or `auth`) in the live CRL/OCSP responder.
    Revoke {
        /// Certificate slot (`sign` or `auth`).
        #[arg(default_value = "sign")]
        slot: String,
        /// RFC 5280 CRLReason (`key-compromise`, `superseded`, `cessation-of-operation`, `certificate-hold`, `unspecified`).
        #[arg(long, default_value = "cessation-of-operation")]
        reason: String,
    },
    /// Clear revocation on a certificate slot (`sign` or `auth`) in the live CRL/OCSP responder.
    Unrevoke {
        /// Certificate slot (`sign` or `auth`).
        #[arg(default_value = "sign")]
        slot: String,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("dnie-sim error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Command::Init {
            dir,
            profile,
            pin,
            can,
            given_name,
            surname,
            idces,
            seed,
        } => {
            let preset: Preset = profile
                .parse()
                .map_err(|e: dnie_sim_core::ProfileError| e.to_string())?;
            let mut cfg = CardConfig::from_preset(preset);
            cfg.pin = pin;
            cfg.can = can;
            cfg.seed = seed;
            if let Some(g) = given_name {
                cfg.citizen.given_name = g;
            }
            if let Some(s) = surname {
                cfg.citizen.surname = s;
            }
            if let Some(id) = idces {
                cfg.citizen.serial_number = id;
            }
            cfg.validate().map_err(|e| e.to_string())?;
            init_card_bundle(&dir, cfg).map_err(|e| e.to_string())?;
            println!(
                "Initialized synthetic DNIe card bundle in {}",
                dir.display()
            );
            println!("  Config: {}", dir.join("card.toml").display());
            println!("  Root CA: {}", dir.join("root-ca.pem").display());
            Ok(())
        }
        Command::ExportCa { config, csca, out } => {
            let cfg = match config {
                Some(path) => CardConfig::load_file(&path).map_err(|e| e.to_string())?,
                None => CardConfig::default(),
            };
            let card = VirtualCard::new(cfg).map_err(|e| e.to_string())?;
            let pem = if csca {
                card.with_bundle(|b| b.csca_pem())
                    .map_err(|e| e.to_string())?
            } else {
                card.root_ca_pem().map_err(|e| e.to_string())?
            };
            fs::write(&out, pem).map_err(|e| e.to_string())?;
            println!(
                "Exported synthetic {} PEM to {}",
                if csca { "ICAO 9303 CSCA" } else { "Root CA" },
                out.display()
            );
            Ok(())
        }
        Command::Vpcd {
            host,
            port,
            config,
            profile,
            apdu_profile,
            control_port,
            ca_server_port,
            export_cwa_keyset,
            pin_pad,
            trace,
            trace_json,
            trace_secrets,
        } => {
            let mut cfg = match config {
                Some(path) => CardConfig::load_file(&path).map_err(|e| e.to_string())?,
                None => {
                    let preset: Preset = profile
                        .parse()
                        .map_err(|e: dnie_sim_core::ProfileError| e.to_string())?;
                    CardConfig::from_preset(preset)
                }
            };
            if pin_pad {
                cfg.protected_auth_path = true;
            }
            let apdu_prof: ApduProfile = apdu_profile.parse()?;
            if let Some(ref keyset_path) = export_cwa_keyset {
                let json = dnie_sim_vpcd::cwa14890::TestCwaKeySet::shared().export_json();
                std::fs::write(keyset_path, json).map_err(|e| e.to_string())?;
            }
            let card = VirtualCard::new(cfg).map_err(|e| e.to_string())?;
            if let Some(cport) = control_port {
                let bound = spawn_control_server(cport, card.clone()).map_err(|e| e.to_string())?;
                eprintln!("dnie-sim-vpcd: control server listening on {bound}");
            }
            if let Some(ca_port) = ca_server_port {
                let bound =
                    spawn_ca_http_server(ca_port, card.clone()).map_err(|e| e.to_string())?;
                eprintln!("dnie-sim-vpcd: CRL/OCSP HTTP server listening on http://{bound}");
            }
            let trace_sink = build_trace_sink(trace, trace_json, trace_secrets);
            let mut iso_card = Iso7816Card::new(card, apdu_prof).with_trace(trace_sink);
            connect_and_serve(&host, port, &mut iso_card).map_err(|e| e.to_string())
        }
        Command::NfcBridge {
            listen,
            config,
            profile,
            framing,
            control_port,
            ca_server_port,
            trace,
            trace_json,
            trace_secrets,
        } => {
            let cfg = match config {
                Some(path) => CardConfig::load_file(&path).map_err(|e| e.to_string())?,
                None => {
                    let preset: Preset = profile
                        .parse()
                        .map_err(|e: dnie_sim_core::ProfileError| e.to_string())?;
                    CardConfig::from_preset(preset)
                }
            };
            let framing_mode: NfcFraming = framing.parse()?;
            let apdu_prof = if cfg.require_pace {
                ApduProfile::DnieNfcPace
            } else {
                ApduProfile::IsoAppletPkcs15
            };
            let card = VirtualCard::new(cfg).map_err(|e| e.to_string())?;
            if let Some(cport) = control_port {
                let bound = spawn_control_server(cport, card.clone()).map_err(|e| e.to_string())?;
                eprintln!("dnie-sim nfc-bridge: control server listening on {bound}");
            }
            if let Some(ca_port) = ca_server_port {
                let bound =
                    spawn_ca_http_server(ca_port, card.clone()).map_err(|e| e.to_string())?;
                eprintln!("dnie-sim nfc-bridge: CRL/OCSP HTTP server listening on http://{bound}");
            }
            let trace_sink = build_trace_sink(trace, trace_json, trace_secrets);
            eprintln!(
                "dnie-sim nfc-bridge: listening on {listen} ({framing_mode:?}, {apdu_prof:?})"
            );
            let mut iso_card = Iso7816Card::new(card, apdu_prof).with_trace(trace_sink);
            run_nfc_bridge(&listen, &mut iso_card, framing_mode).map_err(|e| e.to_string())
        }
        Command::CaServer {
            port,
            config,
            profile,
            control_port,
        } => {
            let cfg = match config {
                Some(path) => CardConfig::load_file(&path).map_err(|e| e.to_string())?,
                None => {
                    let preset: Preset = profile
                        .parse()
                        .map_err(|e: dnie_sim_core::ProfileError| e.to_string())?;
                    CardConfig::from_preset(preset)
                }
            };
            let card = VirtualCard::new(cfg).map_err(|e| e.to_string())?;
            if let Some(cport) = control_port {
                let bound = spawn_control_server(cport, card.clone()).map_err(|e| e.to_string())?;
                eprintln!("dnie-sim ca-server: control server listening on {bound}");
            }
            let bound = spawn_ca_http_server(port, card).map_err(|e| e.to_string())?;
            eprintln!("dnie-sim ca-server: listening on http://{bound}");
            eprintln!("  CRL:      http://{bound}/crls/dnie-test.crl");
            eprintln!("  OCSP:     http://{bound}/ocsp");
            eprintln!("  CA chain: http://{bound}/ca-chain.pem");
            eprintln!("  CSCA:     http://{bound}/csca.pem");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        Command::Ctl { addr, action } => {
            let req = match action {
                CtlAction::Status => ControlRequest::Status,
                CtlAction::Insert => ControlRequest::SetPresent { present: true },
                CtlAction::Remove => ControlRequest::SetPresent { present: false },
                CtlAction::PinPad { mode } => ControlRequest::SetPinPad {
                    enabled: parse_on_off(&mode)?,
                },
                CtlAction::AlwaysAuth { mode } => ControlRequest::SetAlwaysAuthenticate {
                    enabled: parse_on_off(&mode)?,
                },
                CtlAction::ResetPin => ControlRequest::ResetPin,
                CtlAction::LockPin => ControlRequest::LockPin,
                CtlAction::Fault { spec } => ControlRequest::SetFault {
                    fault: parse_fault(&spec)?,
                },
                CtlAction::SwitchProfile { preset } => ControlRequest::SwitchProfile {
                    preset: preset
                        .parse()
                        .map_err(|e: dnie_sim_core::ProfileError| e.to_string())?,
                },
                CtlAction::Revoke { slot, reason } => ControlRequest::Revoke {
                    slot: parse_slot(&slot)?,
                    reason: reason.parse::<RevocationReason>()?,
                },
                CtlAction::Unrevoke { slot } => ControlRequest::Unrevoke {
                    slot: parse_slot(&slot)?,
                },
            };
            let resp = send_control_command(&addr, &req).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            if !resp.ok {
                return Err(resp
                    .error
                    .unwrap_or_else(|| "control command failed".into()));
            }
            Ok(())
        }
    }
}

fn build_trace_sink(trace: bool, trace_json: Option<PathBuf>, trace_secrets: bool) -> TraceSink {
    let redact_secrets = !trace_secrets;
    if let Some(path) = trace_json {
        TraceSink::new(TraceConfig::JsonFile {
            path,
            redact_secrets,
        })
    } else if trace {
        TraceSink::new(TraceConfig::Stderr { redact_secrets })
    } else {
        TraceSink::from_env()
    }
}

fn parse_slot(raw: &str) -> Result<KeySlot, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sign" | "signature" | "certfirma" | "02" | "2" => Ok(KeySlot::Signature),
        "auth" | "authentication" | "certautenticacion" | "01" | "1" => Ok(KeySlot::Authentication),
        other => Err(format!(
            "unknown slot '{other}' (expected 'sign' or 'auth')"
        )),
    }
}

fn parse_on_off(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        other => Err(format!("expected 'on' or 'off', got '{other}'")),
    }
}

fn parse_fault(raw: &str) -> Result<FaultMode, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "none" {
        return Ok(FaultMode::None);
    }
    if lower == "corrupt-sig" || lower == "corrupt_signature" {
        return Ok(FaultMode::CorruptSignature);
    }
    if lower == "remove-on-sign" || lower == "remove_on_sign" {
        return Ok(FaultMode::RemoveOnSign);
    }
    if lower == "general-error" || lower == "general_error" {
        return Ok(FaultMode::GeneralError);
    }
    if let Some(ms_str) = lower.strip_prefix("delay:") {
        let ms: u64 = ms_str
            .parse()
            .map_err(|_| format!("invalid delay milliseconds: '{ms_str}'"))?;
        return Ok(FaultMode::DelayMs { ms });
    }
    Err(format!(
        "unknown fault '{raw}' (expected none, corrupt-sig, remove-on-sign, general-error, or delay:<ms>)"
    ))
}
