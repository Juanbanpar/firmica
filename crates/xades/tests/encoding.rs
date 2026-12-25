use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::software_key::SoftwareKey;
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use firmica_xades::{preflight, sign, XadesError, XmlMode};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509Name, X509},
};
use std::{fs, process::Command, time::SystemTime};

struct DigestOnly {
    key: SoftwareKey,
    capabilities: Vec<SigningCapability>,
}
impl SigningKey for DigestOnly {
    fn identity(&self) -> &CertificateIdentity {
        self.key.identity()
    }
    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }
    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        assert_eq!(input.kind(), algorithm.digest_input_kind());
        self.key.sign(algorithm, input)
    }
}

fn xmlsec_verify(bytes: &[u8], certificate: &[u8]) -> bool {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("signature.xml"), bytes).unwrap();
    fs::write(
        temp.path().join("certificate.pem"),
        X509::from_der(certificate).unwrap().to_pem().unwrap(),
    )
    .unwrap();
    Command::new("xmlsec1")
        .current_dir(temp.path())
        .args([
            "--verify",
            "--trusted-pem",
            "certificate.pem",
            "--enabled-reference-uris",
            "empty,same-doc",
            "--id-attr:Id",
            "http://uri.etsi.org/01903/v1.3.2#:SignedProperties",
            "--id-attr:Id",
            "http://www.w3.org/2000/09/xmldsig#:Object",
            "signature.xml",
        ])
        .output()
        .expect("XMLSec CLI required for independent verification")
        .status
        .success()
}

#[test]
fn rejects_dtd_wrapping_duplicate_ids_and_external_base() {
    for content in [
        "<!DOCTYPE a SYSTEM 'file:///etc/passwd'><a/>",
        "<!DOCTYPE a [<!ENTITY e 'value'>]><a>&e;</a>",
        "<a><b Id='dup'/><c xml:id='dup'/></a>",
        "<a Id='Firmica-Properties'/>",
        "<a xml:base='https://example.test/'/>",
        "<a xmlns:s='http://www.w3.org/2000/09/xmldsig#'><s:Signature/></a>",
        "not XML",
    ] {
        assert_eq!(
            preflight(content.as_bytes(), XmlMode::Enveloped),
            Err(XadesError::InvalidXml)
        );
    }
    assert!(preflight(b"\0\xff", XmlMode::Enveloped).is_err());
    assert!(preflight(b"\0\xff", XmlMode::Enveloping).is_ok());
    assert!(preflight(b"\0\xff", XmlMode::Detached).is_ok());
}

#[test]
fn deduplicates_leaf_certificate_when_repeated_in_additional_certificates() {
    struct DuplicateChainKey {
        inner: SoftwareKey,
        identity: firmica_signing::CertificateIdentity,
    }
    impl SigningKey for DuplicateChainKey {
        fn identity(&self) -> &firmica_signing::CertificateIdentity {
            &self.identity
        }
        fn capabilities(&self) -> &[firmica_signing::SigningCapability] {
            self.inner.capabilities()
        }
        fn sign(
            &mut self,
            algorithm: SignatureAlgorithm,
            input: firmica_signing::SigningInput<'_>,
        ) -> Result<firmica_signing::Signature, firmica_signing::SigningError> {
            self.inner.sign(algorithm, input)
        }
    }
    let inner = key(SignatureAlgorithm::EcdsaP256Sha256);
    let mut identity = inner.identity().clone();
    identity
        .additional_certificates
        .push(identity.certificate_der.clone());
    let mut wrapped = DuplicateChainKey { inner, identity };
    let signed = sign(
        &mut wrapped,
        b"<doc/>",
        SignatureAlgorithm::EcdsaP256Sha256,
        XmlMode::Enveloped,
        SystemTime::now(),
    )
    .unwrap();
    let check = firmica_xades::verify(&signed).unwrap().unwrap();
    assert_eq!(
        check.status,
        firmica_signing::verification::Integrity::Valid
    );
}

#[test]
fn properties_bind_the_certificate_content_reference_and_claimed_time() {
    let mut key = key(SignatureAlgorithm::EcdsaP256Sha256);
    for mode in [XmlMode::Enveloped, XmlMode::Enveloping, XmlMode::Detached] {
        let bytes = sign(
            &mut key,
            b"<root/>",
            SignatureAlgorithm::EcdsaP256Sha256,
            mode,
            SystemTime::now(),
        )
        .unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        let doc = roxmltree::Document::parse(text).unwrap();
        let ns = "http://uri.etsi.org/01903/v1.3.2#";
        let properties = doc
            .descendants()
            .find(|n| n.has_tag_name((ns, "SignedProperties")))
            .unwrap();
        assert_eq!(properties.attribute("Id"), Some("Firmica-Properties"));
        let cert_digest = properties
            .descendants()
            .find(|n| n.has_tag_name((ns, "CertDigest")))
            .unwrap();
        let value = cert_digest
            .descendants()
            .find(|n| n.tag_name().name() == "DigestValue")
            .unwrap()
            .text()
            .unwrap();
        assert_eq!(
            B64.decode(value).unwrap(),
            openssl::sha::sha256(&key.identity().certificate_der)
        );
        assert_eq!(
            doc.descendants()
                .filter(|n| n.tag_name().name() == "Reference")
                .count(),
            2
        );
        assert!(doc
            .descendants()
            .find(|n| n.tag_name().name() == "SigningTime")
            .unwrap()
            .text()
            .unwrap()
            .ends_with('Z'));
        let value = doc
            .descendants()
            .find(|n| n.tag_name().name() == "SignatureValue")
            .unwrap()
            .text()
            .unwrap();
        assert_eq!(B64.decode(value).unwrap().len(), 64);
    }
}

#[test]
#[ignore = "requires XMLSec with the OpenSSL backend"]
fn xmlsec_independently_verifies_all_placements_rsa_ec_and_rejects_tampering() {
    for (algorithm, digest_only) in [
        (SignatureAlgorithm::RsaPkcs1v15Sha256, false),
        (SignatureAlgorithm::RsaPkcs1v15Sha256, true),
        (SignatureAlgorithm::RsaPkcs1v15Sha384, false),
        (SignatureAlgorithm::RsaPkcs1v15Sha384, true),
        (SignatureAlgorithm::RsaPkcs1v15Sha512, false),
        (SignatureAlgorithm::RsaPkcs1v15Sha512, true),
        (SignatureAlgorithm::EcdsaP256Sha256, false),
        (SignatureAlgorithm::EcdsaP256Sha256, true),
        (SignatureAlgorithm::EcdsaP384Sha384, false),
        (SignatureAlgorithm::EcdsaP384Sha384, true),
    ] {
        let provider = key(algorithm);
        let mut key: Box<dyn SigningKey> = if digest_only {
            let capabilities = provider
                .capabilities()
                .iter()
                .copied()
                .filter(|c| c.algorithm == algorithm && c.input == algorithm.digest_input_kind())
                .collect();
            Box::new(DigestOnly {
                key: provider,
                capabilities,
            })
        } else {
            Box::new(provider)
        };
        for mode in [XmlMode::Enveloped, XmlMode::Enveloping, XmlMode::Detached] {
            let cases: &[&[u8]] = if mode == XmlMode::Enveloped {
                &[b"<r/>",b"<?xml version='1.0'?>\r\n<r xmlns='urn:test' xml:lang='es'><p:a xmlns:p='urn:other' z='2' a='1'>hello &amp; world</p:a><!-- comment --></r>"]
            } else {
                &[b"", b"\0\xffBinary document\r\n"]
            };
            for content in cases {
                let signed =
                    sign(key.as_mut(), content, algorithm, mode, SystemTime::now()).unwrap();
                assert!(
                    xmlsec_verify(&signed, &key.identity().certificate_der),
                    "{algorithm:?} {mode:?}: {}",
                    String::from_utf8_lossy(&signed)
                );
                if mode == XmlMode::Enveloping {
                    if let Ok(destination) = std::env::var("FIRMICA_XML_TEST_OUTPUT") {
                        fs::write(destination, &signed).unwrap();
                    }
                }
                // Change an authenticated XAdES property, retaining a valid XML document.
                let text = String::from_utf8(signed)
                    .unwrap()
                    .replace("application/octet-stream", "application/other")
                    .replace("text/xml", "text/other");
                assert!(!xmlsec_verify(
                    text.as_bytes(),
                    &key.identity().certificate_der
                ));
            }
        }
    }
}

#[test]
fn offline_verifier_checks_all_local_xades_placements() {
    use firmica_signing::verification::Integrity;
    for &algorithm in SignatureAlgorithm::ALL {
        if algorithm == SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 || algorithm.is_pqc() {
            // Brainpool P-512r1 is verify-only in SoftwareKey; PQC is tested in `firmica-engine`.
            continue;
        }
        let mut key = key(algorithm);
        for mode in [XmlMode::Enveloped, XmlMode::Enveloping, XmlMode::Detached] {
            let signed = sign(
                &mut key,
                b"<example>test</example>",
                algorithm,
                mode,
                SystemTime::now(),
            )
            .unwrap();
            assert_eq!(
                firmica_xades::verify(&signed).unwrap().unwrap().status,
                Integrity::Valid,
                "{mode:?}"
            );
            let xml = String::from_utf8(signed).unwrap();
            let changed = xml.replacen("<ds:DigestValue>", "<ds:DigestValue>A", 1);
            assert_eq!(
                firmica_xades::verify(changed.as_bytes())
                    .unwrap()
                    .unwrap()
                    .status,
                Integrity::Invalid
            );
        }
    }
}

fn key(algorithm: SignatureAlgorithm) -> SoftwareKey {
    let private = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256
        | SignatureAlgorithm::RsaPkcs1v15Sha384
        | SignatureAlgorithm::RsaPkcs1v15Sha512
        | SignatureAlgorithm::RsaPkcs1v15Sha3_256
        | SignatureAlgorithm::RsaPkcs1v15Sha3_384
        | SignatureAlgorithm::RsaPkcs1v15Sha3_512
        | SignatureAlgorithm::RsaPssSha256
        | SignatureAlgorithm::RsaPssSha384
        | SignatureAlgorithm::RsaPssSha512
        | SignatureAlgorithm::RsaPssSha3_256
        | SignatureAlgorithm::RsaPssSha3_384
        | SignatureAlgorithm::RsaPssSha3_512 => {
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
        }
        SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaP256Sha3_256 => {
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
            )
            .unwrap()
        }
        SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaP384Sha3_384 => {
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
            )
            .unwrap()
        }
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaP521Sha3_512 => {
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP521R1).unwrap()).unwrap(),
            )
            .unwrap()
        }
        SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P384R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::Ed25519 => PKey::generate_ed25519().unwrap(),
        SignatureAlgorithm::Ed448 => PKey::generate_ed448().unwrap(),
        other => panic!("unexpected algorithm in default XAdES fixture: {other:?}"),
    };
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "Firmica synthetic PDF test")
        .unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&private).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let md = if algorithm.is_eddsa() {
        MessageDigest::null()
    } else {
        MessageDigest::sha256()
    };
    cert.sign(&private, md).unwrap();
    SoftwareKey::from_pkcs8_der(
        &private.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: cert.build().to_der().unwrap(),
            additional_certificates: Vec::new(),
        },
    )
    .unwrap()
}

#[test]
fn xades_epes_age_policy_facturae_and_xml_escaping_verify() {
    use firmica_signing::verification::Integrity;
    use firmica_xades::{SignaturePolicy, XadesOptions};

    let mut key = key(SignatureAlgorithm::RsaPkcs1v15Sha256);

    // 1. XAdES-EPES with AGE 1.9, SignatureProductionPlace, and claimed roles containing XML metacharacters.
    let age_opts = XadesOptions {
        mode: XmlMode::Enveloped,
        policy: Some(SignaturePolicy::age_19()),
        claimed_roles: vec!["A & <B> \"C\"".into()],
        production_place: Some(firmica_signing::format::SignatureProductionPlace {
            city: Some("Santiago de Compostela".into()),
            state_or_province: Some("A Coruña".into()),
            postal_code: Some("15701".into()),
            country_name: Some("ES".into()),
        }),
        ..XadesOptions::new(XmlMode::Enveloped)
    };
    let signed_age = sign(
        &mut key,
        b"<solicitud><texto>Hola</texto></solicitud>",
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        age_opts,
        SystemTime::now(),
    )
    .unwrap();
    let age_check = firmica_xades::verify(&signed_age).unwrap().unwrap();
    assert_eq!(age_check.status, Integrity::Valid);
    assert_eq!(
        age_check.algorithm,
        Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
    );
    assert!(age_check.claimed_signing_time.is_some());
    assert_eq!(
        age_check.policy.as_deref(),
        Some("urn:oid:2.16.724.1.3.1.1.2.1.9")
    );
    assert_eq!(age_check.claimed_roles, vec!["A & <B> \"C\"".to_owned()]);
    assert_eq!(
        age_check.production_place,
        Some(firmica_signing::format::SignatureProductionPlace {
            city: Some("Santiago de Compostela".into()),
            state_or_province: Some("A Coruña".into()),
            postal_code: Some("15701".into()),
            country_name: Some("ES".into()),
        })
    );
    let age_xml = String::from_utf8(signed_age).unwrap();
    assert!(age_xml.contains("<xades:SignaturePolicyIdentifier>"));
    assert!(age_xml
        .contains("Qualifier=\"OIDAsURN\">urn:oid:2.16.724.1.3.1.1.2.1.9</xades:Identifier>"));
    assert!(
        age_xml.contains("<ds:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>")
    );
    assert!(age_xml.contains("<ds:DigestValue>G7roucf600+f03r/o0bAOQ6WAs0=</ds:DigestValue>"));
    assert!(age_xml.contains("<xades:SPURI>https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf</xades:SPURI>"));
    assert!(
        age_xml.contains("<xades:ClaimedRole>A &amp; &lt;B&gt; &quot;C&quot;</xades:ClaimedRole>")
    );
    assert!(age_xml.contains("<xades:SignatureProductionPlaceV2><xades:City>Santiago de Compostela</xades:City><xades:StateOrProvince>A Coruña</xades:StateOrProvince><xades:PostalCode>15701</xades:PostalCode><xades:CountryName>ES</xades:CountryName></xades:SignatureProductionPlaceV2>"));
    // XSD element order: SigningCertificateV2 < SignaturePolicyIdentifier < SignatureProductionPlaceV2 < SignerRoleV2
    let pos_cert = age_xml.find("</xades:SigningCertificateV2>").unwrap();
    let pos_pol = age_xml.find("<xades:SignaturePolicyIdentifier>").unwrap();
    let pos_place = age_xml.find("<xades:SignatureProductionPlaceV2>").unwrap();
    let pos_role = age_xml.find("<xades:SignerRoleV2>").unwrap();
    assert!(pos_cert < pos_pol && pos_pol < pos_place && pos_place < pos_role);

    // 2. FacturaE 3.1 enveloped signature on a realistic FacturaE XML root.
    let invoice = br#"<?xml version="1.0" encoding="UTF-8"?><fe:Facturae xmlns:fe="http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml"><FileHeader><SchemaVersion>3.2.2</SchemaVersion></FileHeader></fe:Facturae>"#;
    let signed_fe = sign(
        &mut key,
        invoice,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        XadesOptions::facturae(),
        SystemTime::now(),
    )
    .unwrap();
    let fe_check = firmica_xades::verify(&signed_fe).unwrap().unwrap();
    assert_eq!(fe_check.status, Integrity::Valid);
    assert_eq!(
        fe_check.policy.as_deref(),
        Some("http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf")
    );
    // FacturaE uses Inclusive C14N 1.0 (W3C XMLDSig §6.5.1 / FACe).
    let fe_xml = String::from_utf8(signed_fe.clone()).unwrap();
    assert!(fe_xml.contains("http://www.w3.org/TR/2001/REC-xml-c14n-20010315"));
    // W3C XMLDSig §6.6.4: injecting an unsigned sibling <ds:Signature> into a single
    // #enveloped-signature document MUST invalidate the original signature.
    let injected = fe_xml.replace(
        "</fe:Facturae>",
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:Object>injected</ds:Object></ds:Signature></fe:Facturae>",
    );
    let injected_checks = firmica_xades::verify_all(injected.as_bytes()).unwrap();
    assert_eq!(injected_checks[0].status, Integrity::Invalid);
    assert_eq!(fe_check.claimed_roles, vec!["emisor".to_owned()]);
    let fe_xml = String::from_utf8(signed_fe).unwrap();
    assert!(fe_xml.contains("<xades:Identifier>http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf</xades:Identifier>"));
    assert!(fe_xml.contains("<ds:DigestValue>Ohixl6upD6av8N7pEvDABhEL6hM=</ds:DigestValue>"));
    assert!(fe_xml.contains("<ds:KeyInfo Id=\"Firmica-KeyInfo\">"));
    assert!(fe_xml.contains("<ds:RSAKeyValue><ds:Modulus>"));
    assert!(fe_xml.contains("<ds:Reference URI=\"#Firmica-KeyInfo\">"));
    // Tampering inside signed <ds:KeyInfo> must invalidate FacturaE verification.
    let tampered_ki = fe_xml.replacen("<ds:Exponent>", "<ds:Exponent>A", 1);
    assert_eq!(
        firmica_xades::verify(tampered_ki.as_bytes())
            .unwrap()
            .unwrap()
            .status,
        Integrity::Invalid
    );
    assert!(fe_xml.contains("<xades:ClaimedRole>emisor</xades:ClaimedRole>"));
    assert!(fe_xml.contains("<xades:Description>facturae</xades:Description>"));
    assert!(fe_xml.contains("urn:oid:1.2.840.10003.5.109.10"));
    assert!(fe_xml.ends_with("</fe:Facturae>"));

    // 3. FacturaE requires Enveloped mode.
    let bad_fe = XadesOptions {
        mode: XmlMode::Enveloping,
        ..XadesOptions::facturae()
    };
    assert_eq!(
        sign(
            &mut key,
            b"<doc/>",
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            bad_fe,
            SystemTime::now(),
        )
        .err(),
        Some(firmica_xades::XadesError::InvalidPolicy)
    );
}

#[test]
fn xades_enveloped_cosign_appends_second_signature_and_verifies_both() {
    use firmica_signing::verification::Integrity;
    use firmica_xades::{
        cosign, preflight_cosign, verify_all, SignaturePolicy, XadesError, XadesOptions,
    };

    let mut first = key(SignatureAlgorithm::RsaPkcs1v15Sha256);
    let mut second = key(SignatureAlgorithm::EcdsaP256Sha256);
    let xml =
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><expediente><dato>123</dato></expediente>";

    // Unsigned XML cannot be cosigned.
    assert_eq!(
        preflight_cosign(xml, XmlMode::Enveloped),
        Err(XadesError::InvalidXml)
    );

    let first_signed = sign(
        &mut first,
        xml,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        XadesOptions {
            mode: XmlMode::Enveloped,
            policy: Some(SignaturePolicy::age_19()),
            claimed_roles: vec!["Primero".into()],
            ..XadesOptions::new(XmlMode::Enveloped)
        },
        SystemTime::now(),
    )
    .unwrap();
    preflight_cosign(&first_signed, XmlMode::Enveloped).unwrap();

    let cosigned = cosign(
        &mut second,
        &first_signed,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions {
            mode: XmlMode::Enveloped,
            policy: Some(SignaturePolicy::age_19()),
            claimed_roles: vec!["Segundo".into()],
            ..XadesOptions::new(XmlMode::Enveloped)
        },
        SystemTime::now(),
    )
    .unwrap();

    // Single-signature verify() stays fail-closed for >1 signatures; verify_all() checks both.
    assert_eq!(
        firmica_xades::verify(&cosigned),
        Err(firmica_xades::VerificationError::Unsupported)
    );
    let checks = verify_all(&cosigned).unwrap();
    assert_eq!(checks.len(), 2);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(
        checks[0].algorithm,
        Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
    );
    assert_eq!(checks[0].claimed_roles, vec!["Primero".to_owned()]);
    assert_eq!(checks[1].status, Integrity::Valid);
    assert_eq!(
        checks[1].algorithm,
        Some(SignatureAlgorithm::EcdsaP256Sha256)
    );
    assert_eq!(checks[1].claimed_roles, vec!["Segundo".to_owned()]);

    // Tampering with document payload invalidates BOTH signatures.
    let tampered = String::from_utf8(cosigned)
        .unwrap()
        .replace("<dato>123</dato>", "<dato>999</dato>");
    let tampered_checks = verify_all(tampered.as_bytes()).unwrap();
    assert_eq!(tampered_checks.len(), 2);
    assert_eq!(tampered_checks[0].status, Integrity::Invalid);
    assert_eq!(tampered_checks[1].status, Integrity::Invalid);

    // Non-enveloped cosign fails closed.
    assert_eq!(
        preflight_cosign(&first_signed, XmlMode::Enveloping),
        Err(XadesError::InvalidXml)
    );
}

#[test]
fn xades_t_embeds_signature_timestamp_without_breaking_signature() {
    use firmica_signing::verification::Integrity;
    use firmica_xades::{
        add_timestamp_token, latest_signature_value_c14n, verify_all_with_timestamps,
    };

    let mut signer = key(SignatureAlgorithm::RsaPkcs1v15Sha256);
    let signed = sign(
        &mut signer,
        b"<doc><value>42</value></doc>",
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        XmlMode::Enveloped,
        SystemTime::now(),
    )
    .unwrap();
    let c14n_sig_val = latest_signature_value_c14n(&signed).unwrap();
    assert!(std::str::from_utf8(&c14n_sig_val)
        .unwrap()
        .starts_with("<ds:SignatureValue "));

    let fake_token = b"\x30\x03\x02\x01\x01";
    let xades_t = add_timestamp_token(&signed, fake_token).unwrap();
    let results = verify_all_with_timestamps(&xades_t).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].0.status, Integrity::Valid);
    let extracted = results[0].1.as_ref().expect("expected extracted timestamp");
    assert_eq!(extracted.token_der, fake_token);
    assert_eq!(extracted.target_bytes, c14n_sig_val);
}

#[test]
fn facturae_validates_root_namespaces_policy_30_and_ecdsa_key_value() {
    use firmica_signing::verification::Integrity;
    use firmica_xades::{is_facturae_xml, preflight_facturae, SignaturePolicy, XadesOptions};

    // Non-FacturaE XML fails preflight_facturae.
    assert!(!is_facturae_xml(b"<invoice><total>10</total></invoice>"));
    assert_eq!(
        preflight_facturae(b"<invoice><total>10</total></invoice>"),
        Err(XadesError::InvalidXml)
    );
    let mut ec_key = key(SignatureAlgorithm::EcdsaP256Sha256);
    let fe30_invoice = br#"<?xml version="1.0" encoding="UTF-8"?><Facturae xmlns="http://www.facturae.es/Facturae/2007/v3.0/Facturae"><FileHeader><SchemaVersion>3.0</SchemaVersion></FileHeader></Facturae>"#;
    assert!(is_facturae_xml(fe30_invoice));
    preflight_facturae(fe30_invoice).unwrap();

    let fe30_opts = XadesOptions {
        policy: Some(SignaturePolicy::facturae_30()),
        ..XadesOptions::facturae()
    };
    let signed = sign(
        &mut ec_key,
        fe30_invoice,
        SignatureAlgorithm::EcdsaP256Sha256,
        fe30_opts,
        SystemTime::now(),
    )
    .unwrap();
    let check = firmica_xades::verify(&signed).unwrap().unwrap();
    assert_eq!(check.status, Integrity::Valid);
    assert_eq!(
        check.policy.as_deref(),
        Some("http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_0.pdf")
    );
    let xml = String::from_utf8(signed).unwrap();
    assert!(xml.contains("xmfh8D/Ec/hHeE1IB4zPd61zHIY="));
    assert!(xml.contains("<dsig11:ECKeyValue"));
    assert!(xml.contains("urn:oid:1.2.840.10045.3.1.7"));
}

#[test]
fn xades_recursive_countersign_distinguishes_leafs_and_tree_and_detects_tampering() {
    use firmica_signing::verification::Integrity;
    use firmica_xades::{
        countersign, preflight_countersign, verify_all, CountersignTarget, XadesOptions,
    };

    let mut signer1 = key(SignatureAlgorithm::RsaPkcs1v15Sha256);
    let mut signer2 = key(SignatureAlgorithm::EcdsaP256Sha256);
    let mut signer3 = key(SignatureAlgorithm::RsaPssSha256);

    let base = sign(
        &mut signer1,
        b"<documento><contenido>Original</contenido></documento>",
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        XmlMode::Enveloped,
        SystemTime::now(),
    )
    .unwrap();
    preflight_countersign(&base, CountersignTarget::Leafs).unwrap();

    let level1 = countersign(
        &mut signer2,
        &base,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions {
            countersign_target: CountersignTarget::Leafs,
            claimed_roles: vec!["Revisor".into()],
            ..XadesOptions::new(XmlMode::Enveloped)
        },
        SystemTime::now(),
    )
    .unwrap();
    let c1 = verify_all(&level1).unwrap();
    assert_eq!(c1.len(), 2);
    assert!(!c1[0].is_countersignature);
    assert!(c1[1].is_countersignature);
    assert_eq!(c1[1].claimed_roles, vec!["Revisor".to_owned()]);
    assert!(c1.iter().all(|c| c.status == Integrity::Valid));

    // Leafs countersigns only the leaf countersignature (total 3 records).
    let leafs = countersign(
        &mut signer3,
        &level1,
        SignatureAlgorithm::RsaPssSha256,
        XadesOptions {
            countersign_target: CountersignTarget::Leafs,
            ..XadesOptions::new(XmlMode::Enveloped)
        },
        SystemTime::now(),
    )
    .unwrap();
    let leaf_checks = verify_all(&leafs).unwrap();
    assert_eq!(leaf_checks.len(), 3);
    assert_eq!(
        leaf_checks.iter().filter(|c| c.is_countersignature).count(),
        2
    );
    assert!(leaf_checks.iter().all(|c| c.status == Integrity::Valid));

    // Tree countersigns BOTH primary and first countersignature (total 4 records).
    let tree = countersign(
        &mut signer3,
        &level1,
        SignatureAlgorithm::RsaPssSha256,
        XadesOptions {
            countersign_target: CountersignTarget::Tree,
            ..XadesOptions::new(XmlMode::Enveloped)
        },
        SystemTime::now(),
    )
    .unwrap();
    let tree_checks = verify_all(&tree).unwrap();
    assert_eq!(tree_checks.len(), 4);
    assert_eq!(
        tree_checks.iter().filter(|c| c.is_countersignature).count(),
        3
    );
    assert!(tree_checks.iter().all(|c| c.status == Integrity::Valid));

    // Tampering with the primary SignatureValue invalidates BOTH the primary and its countersignature.
    let xml = String::from_utf8(level1).unwrap();
    let tampered = xml.replacen(
        "<ds:SignatureValue Id=\"Firmica-SignatureValue\">",
        "<ds:SignatureValue Id=\"Firmica-SignatureValue\">AA",
        1,
    );
    let tampered_checks = verify_all(tampered.as_bytes()).unwrap();
    assert_eq!(tampered_checks.len(), 2);
    assert_eq!(tampered_checks[0].status, Integrity::Invalid);
    assert_eq!(tampered_checks[1].status, Integrity::Invalid);
}

#[test]
fn xades_ed25519_rfc9231_round_trips_and_rejects_tampering() {
    use firmica_signing::software_key::SoftwareKey;
    use firmica_signing::{verification::Integrity, CertificateIdentity};
    use firmica_xades::verify;
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        x509::{X509Builder, X509NameBuilder},
    };

    let pkey = PKey::generate_ed25519().unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "Ed25519 XAdES Signer")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(78).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder.sign(&pkey, MessageDigest::null()).unwrap();
    let mut key = SoftwareKey::from_pkcs8_der(
        &pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: builder.build().to_der().unwrap(),
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();

    let signed = sign(
        &mut key,
        b"<document><amount>42</amount></document>",
        SignatureAlgorithm::Ed25519,
        XmlMode::Enveloped,
        SystemTime::now(),
    )
    .unwrap();
    let xml = std::str::from_utf8(&signed).unwrap();
    assert!(xml.contains("http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519"));
    let check = verify(&signed).unwrap().unwrap();
    assert_eq!(check.status, Integrity::Valid);
    assert_eq!(check.algorithm, Some(SignatureAlgorithm::Ed25519));

    let tampered = xml.replace("<amount>42</amount>", "<amount>99</amount>");
    assert_eq!(
        verify(tampered.as_bytes()).unwrap().unwrap().status,
        Integrity::Invalid
    );
}

#[test]
fn xades_b_lt_and_b_lta_validation_values_and_archive_timestamp_round_trip() {
    use firmica_signing::verification::Integrity;
    use firmica_xades::{
        add_archive_timestamp, add_validation_data, archive_timestamp_input, inspect_ltv, verify,
        XadesValidationData,
    };

    let mut signer = key(SignatureAlgorithm::RsaPssSha256);
    let cert_der = signer.identity().certificate_der.clone();
    let signed = sign(
        &mut signer,
        b"<doc><id>1</id></doc>",
        SignatureAlgorithm::RsaPssSha256,
        XmlMode::Enveloped,
        SystemTime::now(),
    )
    .unwrap();

    let synthetic_der = vec![0x30, 0x03, 0x02, 0x01, 0x01];
    let lt_xml = add_validation_data(
        &signed,
        &XadesValidationData {
            certificates: vec![cert_der],
            crls: vec![synthetic_der.clone()],
            ocsps: vec![synthetic_der.clone()],
        },
    )
    .unwrap();
    assert_eq!(verify(&lt_xml).unwrap().unwrap().status, Integrity::Valid);

    let archive_input = archive_timestamp_input(&lt_xml).unwrap();
    assert!(!archive_input.is_empty());

    let lta_xml = add_archive_timestamp(&lt_xml, &synthetic_der).unwrap();
    assert_eq!(verify(&lta_xml).unwrap().unwrap().status, Integrity::Valid);

    let summary = inspect_ltv(&lta_xml).unwrap();
    assert_eq!(summary.certificate_value_count, 1);
    assert_eq!(summary.crl_value_count, 1);
    assert_eq!(summary.ocsp_value_count, 1);
    assert_eq!(summary.archive_timestamps.len(), 1);
    assert_eq!(summary.archive_timestamps[0].token_der, synthetic_der);
    assert_eq!(summary.archive_timestamps[0].target_bytes, archive_input);

    // ETSI EN 319 132-1 §5.5.2.2 step 2: Enveloped ArchiveTimeStamp input must begin with
    // the dereferenced document reference (without <ds:Signature>) followed by SignedProperties.
    assert!(archive_input.starts_with(b"<doc><id>1</id></doc>"));

    // Chained second ArchiveTimeStamp covers the first ArchiveTimeStamp too.
    let archive_input_2 = archive_timestamp_input(&lta_xml).unwrap();
    assert!(archive_input_2.len() > archive_input.len());
    let lta2_xml = add_archive_timestamp(&lta_xml, &synthetic_der).unwrap();
    let summary2 = inspect_ltv(&lta2_xml).unwrap();
    assert_eq!(summary2.archive_timestamps.len(), 2);
    assert_eq!(summary2.archive_timestamps[0].target_bytes, archive_input);
    assert_eq!(summary2.archive_timestamps[1].target_bytes, archive_input_2);

    // Enveloping XAdES ArchiveTimeStamp input begins with raw decoded payload bytes
    // (BASE64 transform -> OCTET_STREAM) and ends with the canonicalized <ds:Object> payload element.
    let raw_payload = b"raw-binary-enveloping-payload";
    let env_signed = sign(
        &mut signer,
        raw_payload,
        SignatureAlgorithm::RsaPssSha256,
        XmlMode::Enveloping,
        SystemTime::now(),
    )
    .unwrap();
    let env_archive = archive_timestamp_input(&env_signed).unwrap();
    assert!(env_archive.starts_with(raw_payload));
    let env_archive_str = String::from_utf8_lossy(&env_archive);
    assert!(env_archive_str.contains("Id=\"Firmica-Content\""));
}

#[test]
fn verifies_rfc9231_parameterized_rsa_pss_signature_method() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use firmica_signing::verification::Integrity;
    use openssl::{
        hash::MessageDigest,
        rsa::Padding,
        sign::{RsaPssSaltlen, Signer as OsslSigner},
    };

    // Start from a valid Firmica RSA-PSS SHA-256 enveloped signature, rewrite
    // <ds:SignatureMethod> to RFC 9231 §2.3.9 parameterized #rsa-pss with <pss:RSAPSSParams>,
    // and re-sign the canonicalized <ds:SignedInfo> with the same RSA key.
    let rsa = Rsa::generate(2048).unwrap();
    let private = PKey::from_rsa(rsa).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "RFC 9231 PSS Signer")
        .unwrap();
    let name = name.build();
    let mut cert_builder = X509::builder().unwrap();
    cert_builder.set_version(2).unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(88).unwrap()).unwrap();
    cert_builder.set_serial_number(&serial).unwrap();
    cert_builder.set_subject_name(&name).unwrap();
    cert_builder.set_issuer_name(&name).unwrap();
    cert_builder.set_pubkey(&private).unwrap();
    cert_builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert_builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    cert_builder
        .sign(&private, MessageDigest::sha256())
        .unwrap();
    let cert_der = cert_builder.build().to_der().unwrap();
    let mut signer = SoftwareKey::from_pkcs8_der(
        &private.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();

    let signed = sign(
        &mut signer,
        b"<doc><value>42</value></doc>",
        SignatureAlgorithm::RsaPssSha256,
        XmlMode::Enveloped,
        SystemTime::now(),
    )
    .unwrap();
    let xml = String::from_utf8(signed).unwrap();

    let parameterized_method = concat!(
        r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#rsa-pss">"#,
        r#"<pss:RSAPSSParams xmlns:pss="http://www.w3.org/2007/05/xmldsig-more#">"#,
        r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>"#,
        r#"<pss:MaskGenerationFunction Algorithm="http://www.w3.org/2007/05/xmldsig-more#MGF1">"#,
        r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>"#,
        r#"</pss:MaskGenerationFunction>"#,
        r#"<pss:SaltLength>32</pss:SaltLength>"#,
        r#"<pss:TrailerField>1</pss:TrailerField>"#,
        r#"</pss:RSAPSSParams>"#,
        r#"</ds:SignatureMethod>"#,
    );
    let old_method = r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"/>"#;
    assert!(xml.contains(old_method));
    let mut rewritten = xml.replacen(old_method, parameterized_method, 1);

    // Canonicalize the rewritten <ds:SignedInfo> with the same Exclusive C14N mode
    // emitted by `sign` and replace <ds:SignatureValue> with a fresh RSA-PSS SHA-256 signature.
    let doc = bergshamra_xml::uppsala::parse(&rewritten).unwrap();
    let signed_info_node = bergshamra_xml::XmlDocument::find_elements(
        &doc,
        "http://www.w3.org/2000/09/xmldsig#",
        "SignedInfo",
    )[0];
    let nodes = bergshamra_xml::NodeSet::tree_without_comments(signed_info_node, &doc);
    let canonical_signed_info = bergshamra_c14n::canonicalize_doc::<&str>(
        &doc,
        bergshamra_c14n::C14nMode::Exclusive,
        Some(&nodes),
        &[],
    )
    .unwrap();

    let mut ossl_signer = OsslSigner::new(MessageDigest::sha256(), &private).unwrap();
    ossl_signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    ossl_signer
        .set_rsa_mgf1_md(MessageDigest::sha256())
        .unwrap();
    ossl_signer
        .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
        .unwrap();
    ossl_signer.update(&canonical_signed_info).unwrap();
    let new_sig_b64 = B64.encode(ossl_signer.sign_to_vec().unwrap());

    let val_open = rewritten.find("<ds:SignatureValue").unwrap();
    let val_start = rewritten[val_open..].find('>').unwrap() + val_open + 1;
    let val_end = rewritten[val_start..].find("</ds:SignatureValue>").unwrap() + val_start;
    rewritten.replace_range(val_start..val_end, &new_sig_b64);

    let check = firmica_xades::verify(rewritten.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(check.status, Integrity::Valid);
    assert_eq!(check.algorithm, Some(SignatureAlgorithm::RsaPssSha256));

    // Tampering SaltLength (32 -> 20) on a saltLen=32 signature must fail verification as Invalid.
    let bad_salt = rewritten.replace(
        "<pss:SaltLength>32</pss:SaltLength>",
        "<pss:SaltLength>20</pss:SaltLength>",
    );
    assert_eq!(
        firmica_xades::verify(bad_salt.as_bytes())
            .unwrap()
            .unwrap()
            .status,
        Integrity::Invalid
    );

    // Reject non-standard TrailerField -> Unsupported.
    let bad_trailer = rewritten.replace(
        "<pss:TrailerField>1</pss:TrailerField>",
        "<pss:TrailerField>2</pss:TrailerField>",
    );
    assert_eq!(
        firmica_xades::verify(bad_trailer.as_bytes())
            .unwrap()
            .unwrap()
            .status,
        Integrity::Unsupported
    );
}
