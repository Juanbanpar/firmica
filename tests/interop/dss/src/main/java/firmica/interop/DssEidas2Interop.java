package firmica.interop;

import eu.europa.esig.dss.attestation.mdoc.creation.MdocPayloadParameters;
import eu.europa.esig.dss.attestation.mdoc.creation.MdocService;
import eu.europa.esig.dss.attestation.mdoc.validation.MdocDeviceResponseDocumentValidator;
import eu.europa.esig.dss.attestation.mdoc.validation.MdocIssuerSignedDocumentValidator;
import eu.europa.esig.dss.attestation.mdoc.validation.MdocValidationParameters;
import eu.europa.esig.dss.attestation.revocation.cwt.validation.statuslist.CWTTokenStatusListValidator;
import eu.europa.esig.dss.attestation.revocation.jwt.validation.statuslist.JWTTokenStatusListValidator;
import eu.europa.esig.dss.attestation.sd.jwt.creation.SDJWTPayloadParameters;
import eu.europa.esig.dss.attestation.sd.jwt.creation.SDJWTService;
import eu.europa.esig.dss.attestation.sd.jwt.validation.SDJWTCompactDocumentValidator;
import eu.europa.esig.dss.cbades.signature.CBAdESService;
import eu.europa.esig.dss.cbades.signature.CBAdESSignatureParameters;
import eu.europa.esig.dss.cbades.validation.COSEDocumentValidator;
import eu.europa.esig.dss.crl.CRLUtils;
import eu.europa.esig.dss.crl.CRLValidity;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.TimestampWrapper;
import eu.europa.esig.dss.enumerations.AttestationStatus;
import eu.europa.esig.dss.enumerations.COSEStructureType;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.JWSSerializationType;
import eu.europa.esig.dss.enumerations.RevocationOrigin;
import eu.europa.esig.dss.enumerations.SigDMechanism;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.jades.JAdESSignatureParameters;
import eu.europa.esig.dss.lote.json.parsing.JsonLoTEParsingTask;
import eu.europa.esig.dss.lote.json.validation.JsonLoTEValidationTask;
import eu.europa.esig.dss.lote.parsing.LoTEParsingResult;
import eu.europa.esig.dss.lote.source.LoTESource;
import eu.europa.esig.dss.lote.validation.LoTEValidationResult;
import eu.europa.esig.dss.lote.xml.parsing.XmlLoTEParsingTask;
import eu.europa.esig.dss.lote.xml.validation.XmlLoTEValidationTask;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.DSSException;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.http.ResponseEnvelope;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pdfa.PDFAStructureValidator;
import eu.europa.esig.dss.pdfa.PDFAValidationResult;
import eu.europa.esig.dss.simplecertificatereport.SimpleCertificateReport;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.attestation.AttestationRevocationToken;
import eu.europa.esig.dss.spi.client.http.AdvancedDataLoader;
import eu.europa.esig.dss.spi.client.http.DataLoader;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.CRLSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.CRLToken;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.qwac.QWACValidator;
import eu.europa.esig.dss.validation.reports.CertificateReports;
import eu.europa.esig.dss.validation.reports.Reports;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bidirectional eIDAS 2.0 and PDF/A conformance interop harness using official EU DSS 6.5.2.
 *
 * <p>Supports two strictly offline modes:
 * <ul>
 *   <li>{@code validate <ca.der> <manifest.tsv>}: cross-validates Firmica-produced CB-AdES
 *       (B/T/LT/LTA), JSON/XML LoTE, SD-JWT VC, ISO 18013-5 mdoc, JWT/CWT Token Status Lists,
 *       1-QWAC/2-QWAC TLS Certificate Binding, and PDF/A-1b/2b (veraPDF) artifacts.</li>
 *   <li>{@code generate <outDir> <ca.der> <ecCert.der> <ecKey.pk8.der> <ca.crl> <tsa.cnf>
 *       <tsa.pem> <tsa.key> <ca.pem>}: authors canonical EU DSS 6.5.2 CB-AdES (B/T/LT/LTA),
 *       SD-JWT VC, and ISO 18013-5 mdoc artifacts plus extracts official eIDAS 2.0 XML policy
 *       files for Firmica to cross-verify.</li>
 * </ul>
 */
public final class DssEidas2Interop {
    private DssEidas2Interop() {}

    public static void main(String[] args) throws Exception {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            BouncyCastleProvider bc = new BouncyCastleProvider();
            bc.put("Alg.Alias.MessageDigest.SHAKE-256", "SHAKE256-512");
            Security.addProvider(bc);
        }
        if (args.length < 2) {
            System.err.println("Usage: DssEidas2Interop <validate|generate> ...");
            System.exit(2);
        }
        if ("validate".equals(args[0])) {
            runValidate(args);
        } else if ("generate".equals(args[0])) {
            runGenerate(args);
        } else {
            System.err.println("Unknown mode: " + args[0]);
            System.exit(2);
        }
    }

    // =========================================================================
    // Mode 1: Firmica -> EU DSS 6.5.2 cross-validation
    // =========================================================================

    private static void runValidate(String[] args) throws Exception {
        if (args.length != 3) {
            System.err.println("Usage: DssEidas2Interop validate <ca.der> <manifest.tsv>");
            System.exit(2);
        }
        CertificateToken caCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(args[1])));
        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(caCert);

        CommonCertificateVerifier verifier = new CommonCertificateVerifier(true);
        verifier.setTrustedCertSources(trusted);
        verifier.setCrlSource(null);
        verifier.setOcspSource(null);
        verifier.setAIASource(null);

        List<String> lines = Files.readAllLines(Path.of(args[2]), StandardCharsets.UTF_8);
        int passed = 0;
        int failures = 0;

        for (String line : lines) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] cols = line.split("\t", -1);
            if (cols.length < 5) {
                throw new IllegalArgumentException("Malformed eIDAS 2.0 manifest line: " + line);
            }
            String kind = cols[0];
            String label = cols[1];
            Path artifactPath = Path.of(cols[2]);
            String extra1 = cols[3];
            String extra2 = cols[4];

            try {
                switch (kind) {
                    case "CBADES" -> validateCbades(verifier, label, artifactPath, extra1, extra2);
                    case "SD_JWT" -> validateSdJwt(verifier, label, artifactPath);
                    case "MDOC_ISSUER_SIGNED" -> validateMdoc(verifier, label, artifactPath, false, "");
                    case "MDOC_DEVICE_RESPONSE" -> validateMdoc(verifier, label, artifactPath, true, extra1);
                    case "JWT_STATUS_LIST" -> validateStatusList(label, artifactPath, false);
                    case "CWT_STATUS_LIST" -> validateStatusList(label, artifactPath, true);
                    case "JSON_LOTE" -> validateLoTE(label, artifactPath, extra1, false);
                    case "XML_LOTE" -> validateLoTE(label, artifactPath, extra1, true);
                    case "QWAC_2_BINDING" -> validateQwac2Binding(verifier, label, artifactPath, extra1, extra2);
                    case "PDFA" -> validatePdfA(label, artifactPath, Boolean.parseBoolean(extra1), extra2);
                    default -> throw new IllegalArgumentException("Unknown eIDAS 2.0 kind: " + kind);
                }
                passed++;
            } catch (Throwable t) {
                failures++;
                System.err.println("FAIL [" + label + "] (" + kind + "): " + t.getMessage());
                t.printStackTrace(System.err);
            }
        }

        System.out.println("EU DSS 6.5.2 eIDAS 2.0 & PDF/A interop summary: " + passed + " passed, " + failures + " failed");
        if (failures > 0 || passed == 0) {
            System.exit(1);
        }
    }

    private static void validateCbades(
            CommonCertificateVerifier verifier,
            String label,
            Path signedPath,
            String expectedLevel,
            String detachedPath) {
        DSSDocument doc = new FileDocument(signedPath.toFile());
        COSEDocumentValidator validator = new COSEDocumentValidator(doc);
        validator.setCertificateVerifier(verifier);
        if (!detachedPath.isEmpty()) {
            validator.setDetachedContents(Collections.singletonList(new FileDocument(new File(detachedPath))));
        }
        Reports reports = validator.validateDocument();
        DiagnosticData diag = reports.getDiagnosticData();
        SimpleReport simple = reports.getSimpleReport();

        List<SignatureWrapper> sigs = diag.getSignatures();
        if (sigs.isEmpty()) {
            throw new AssertionError("COSEDocumentValidator found 0 signatures");
        }
        SignatureWrapper sig = sigs.get(0);
        if (!sig.isSignatureIntact() || !sig.isSignatureValid()) {
            throw new AssertionError("CB-AdES signature invalid: intact=" + sig.isSignatureIntact()
                    + " valid=" + sig.isSignatureValid());
        }
        String actualFormat = sig.getSignatureFormat() != null ? sig.getSignatureFormat().name() : "UNKNOWN";
        if (!expectedLevel.equals(actualFormat)) {
            throw new AssertionError("CB-AdES format mismatch: expected=" + expectedLevel + " actual=" + actualFormat);
        }
        for (TimestampWrapper ts : sig.getTimestampList()) {
            if (!ts.isMessageImprintDataFound() || !ts.isMessageImprintDataIntact()) {
                throw new AssertionError("CB-AdES timestamp imprint failed for type=" + ts.getType());
            }
            if (!ts.isSignatureIntact() || !ts.isSignatureValid()) {
                throw new AssertionError("CB-AdES timestamp signature invalid for type=" + ts.getType());
            }
        }
        Indication ind = simple.getIndication(sig.getId());
        if (expectedLevel.endsWith("_LT") || expectedLevel.endsWith("_LTA")) {
            if (ind != Indication.TOTAL_PASSED) {
                throw new AssertionError("Expected TOTAL_PASSED for " + expectedLevel
                        + ", got " + ind + "/" + simple.getSubIndication(sig.getId())
                        + " errors=" + simple.getAdESValidationErrors(sig.getId()));
            }
        }
        System.out.println("PASS [" + label + "] format=" + actualFormat
                + " indication=" + ind + " timestamps=" + sig.getTimestampList().size());
    }

    private static void validateSdJwt(
            CommonCertificateVerifier verifier,
            String label,
            Path sdJwtPath) {
        DSSDocument doc = new FileDocument(sdJwtPath.toFile());
        SDJWTCompactDocumentValidator validator = new SDJWTCompactDocumentValidator(doc);
        validator.setCertificateVerifier(verifier);
        Reports reports = validator.validateDocument();
        DiagnosticData diag = reports.getDiagnosticData();
        List<SignatureWrapper> sigs = diag.getSignatures();
        if (sigs.isEmpty()) {
            throw new AssertionError("SDJWTCompactDocumentValidator found 0 signatures");
        }
        SignatureWrapper sig = sigs.get(0);
        if (!sig.isSignatureIntact() || !sig.isSignatureValid()) {
            throw new AssertionError("SD-JWT signature invalid: intact=" + sig.isSignatureIntact()
                    + " valid=" + sig.isSignatureValid());
        }
        System.out.println("PASS [" + label + "] sd-jwt intact=true valid=true");
    }

    private static void validateMdoc(
            CommonCertificateVerifier verifier,
            String label,
            Path mdocPath,
            boolean deviceResponse,
            String sessionTranscriptPath) {
        DSSDocument doc = new FileDocument(mdocPath.toFile());
        SignedDocumentValidator validator;
        if (deviceResponse) {
            MdocDeviceResponseDocumentValidator dr = new MdocDeviceResponseDocumentValidator(doc);
            if (!sessionTranscriptPath.isEmpty()) {
                MdocValidationParameters params = new MdocValidationParameters();
                params.setSessionTranscript(new FileDocument(new File(sessionTranscriptPath)));
                dr.setAttestationValidationParameters(params);
            }
            validator = dr;
        } else {
            validator = new MdocIssuerSignedDocumentValidator(doc);
        }
        validator.setCertificateVerifier(verifier);
        Reports reports = validator.validateDocument();
        DiagnosticData diag = reports.getDiagnosticData();
        List<SignatureWrapper> sigs = diag.getSignatures();
        if (sigs.isEmpty()) {
            throw new AssertionError("mdoc validator found 0 signatures");
        }
        SignatureWrapper sig = sigs.get(0);
        if (!sig.isSignatureIntact() || !sig.isSignatureValid()) {
            throw new AssertionError("mdoc issuerAuth signature invalid: intact=" + sig.isSignatureIntact()
                    + " valid=" + sig.isSignatureValid());
        }
        System.out.println("PASS [" + label + "] mdoc(" + (deviceResponse ? "DeviceResponse" : "IssuerSigned")
                + ") intact=true valid=true sigs=" + sigs.size());
    }

    private static void validateStatusList(String label, Path listPath, boolean cwt) throws Exception {
        byte[] bytes = Files.readAllBytes(listPath);
        AttestationRevocationToken tok0;
        AttestationRevocationToken tok1;
        AttestationRevocationToken tok2;
        AttestationRevocationToken tok3;
        if (cwt) {
            CWTTokenStatusListValidator v = new CWTTokenStatusListValidator(bytes);
            if (!v.isSupported(bytes)) {
                throw new AssertionError("CWTTokenStatusListValidator rejected Firmica CWT Status List");
            }
            tok0 = v.getRevocationToken(0);
            tok1 = v.getRevocationToken(1);
            tok2 = v.getRevocationToken(2);
            tok3 = v.getRevocationToken(3);
        } else {
            JWTTokenStatusListValidator v = new JWTTokenStatusListValidator(bytes);
            if (!v.isSupported(bytes)) {
                throw new AssertionError("JWTTokenStatusListValidator rejected Firmica JWT Status List");
            }
            tok0 = v.getRevocationToken(0);
            tok1 = v.getRevocationToken(1);
            tok2 = v.getRevocationToken(2);
            tok3 = v.getRevocationToken(3);
        }
        if (tok0.getStatus() != AttestationStatus.VALID
                || tok1.getStatus() != AttestationStatus.INVALID
                || tok2.getStatus() != AttestationStatus.SUSPENDED
                || tok3.getStatus() != AttestationStatus.VALID) {
            throw new AssertionError("Unexpected status list entries: [0]=" + tok0.getStatus()
                    + " [1]=" + tok1.getStatus() + " [2]=" + tok2.getStatus() + " [3]=" + tok3.getStatus());
        }
        System.out.println("PASS [" + label + "] " + (cwt ? "CWT" : "JWT")
                + " statusList=[VALID,INVALID,SUSPENDED,VALID]");
    }

    private static void validateLoTE(String label, Path lotePath, String signerCertDerPath, boolean xml)
            throws Exception {
        DSSDocument doc = new FileDocument(lotePath.toFile());
        CertificateToken signerCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(signerCertDerPath)));
        CommonCertificateSource certSource = new CommonCertificateSource();
        certSource.addCertificate(signerCert);

        LoTEValidationResult valResult = xml
                ? new XmlLoTEValidationTask(doc, certSource).get()
                : new JsonLoTEValidationTask(doc, certSource).get();
        if (valResult.getIndication() != Indication.TOTAL_PASSED && valResult.getIndication() != Indication.PASSED) {
            throw new AssertionError("LoTE validation failed: indication=" + valResult.getIndication()
                    + " sub=" + valResult.getSubIndication());
        }

        LoTESource source = new LoTESource();
        source.setUrl("https://lote.example.invalid/lote." + (xml ? "xml" : "json"));
        source.setCertificateSource(certSource);
        LoTEParsingResult parsed = xml
                ? new XmlLoTEParsingTask(doc, source).get()
                : new JsonLoTEParsingTask(doc, source).get();
        if (parsed.getTerritory() == null || !"ES".equals(parsed.getTerritory())) {
            throw new AssertionError("LoTE territory mismatch: " + parsed.getTerritory());
        }
        if (parsed.getSequenceNumber() == null || parsed.getSequenceNumber() != 42) {
            throw new AssertionError("LoTE sequence number mismatch: " + parsed.getSequenceNumber());
        }
        if (parsed.getTrustedEntities() == null || parsed.getTrustedEntities().isEmpty()) {
            throw new AssertionError("LoTE parser extracted 0 trusted entities");
        }
        System.out.println("PASS [" + label + "] LoTE(" + (xml ? "XML" : "JSON")
                + ") indication=" + valResult.getIndication()
                + " territory=" + parsed.getTerritory()
                + " seq=" + parsed.getSequenceNumber()
                + " entities=" + parsed.getTrustedEntities().size());
    }

    private static void validateQwac2Binding(
            CommonCertificateVerifier verifier,
            String label,
            Path bindingJwsPath,
            String tlsCertDerPath,
            String websiteUrl) throws Exception {
        byte[] bindingBytes = Files.readAllBytes(bindingJwsPath);
        CertificateToken tlsCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(tlsCertDerPath)));
        String bindingUrl = websiteUrl + "/.well-known/tls-certificate-binding.jws";

        Map<String, ResponseEnvelope> responses = new HashMap<>();
        ResponseEnvelope siteResp = new ResponseEnvelope("<html>ok</html>".getBytes(StandardCharsets.UTF_8));
        siteResp.setHeaders(Map.of("Link", List.of("<" + bindingUrl + ">; rel=\"tls-certificate-binding\"")));
        siteResp.setTLSCertificates(new Certificate[]{tlsCert.getCertificate()});
        responses.put(websiteUrl, siteResp);

        ResponseEnvelope jwsResp = new ResponseEnvelope(bindingBytes);
        jwsResp.setHeaders(Map.of("Content-Type", List.of("application/jose")));
        responses.put(bindingUrl, jwsResp);

        QWACValidator validator = QWACValidator.fromUrlAndCertificate(websiteUrl, tlsCert);
        validator.setCertificateVerifier(verifier);
        validator.setDataLoader(new OfflineAdvancedDataLoader(responses));

        CertificateReports reports = validator.validate();
        DiagnosticData diag = reports.getDiagnosticData();
        SimpleCertificateReport simple = reports.getSimpleReport();

        // Confirm EU DSS 6.5.2 discovered the Link header, fetched the Firmica TLS-Certificate-Binding-v1
        // Compact JAdES JWS, and verified its cryptographic signature & sigD coverage over tlsCert.
        List<SignatureWrapper> sigs = diag.getSignatures();
        if (sigs.isEmpty()) {
            throw new AssertionError("QWACValidator did not parse TLS-Certificate-Binding-v1 JWS signature");
        }
        SignatureWrapper bindingSig = sigs.get(0);
        if (!bindingSig.isSignatureIntact() || !bindingSig.isSignatureValid()) {
            throw new AssertionError("QWACValidator rejected Firmica TLS-Certificate-Binding-v1 JWS: intact="
                    + bindingSig.isSignatureIntact() + " valid=" + bindingSig.isSignatureValid());
        }
        System.out.println("PASS [" + label + "] QWACValidator bindingIntact=true bindingValid=true"
                + " profile=" + simple.getQWACProfile()
                + " bindingInd=" + simple.getTLSBindingSignatureIndication());
    }

    private static void validatePdfA(
            String label,
            Path pdfPath,
            boolean expectedCompliant,
            String expectedProfileSuffix) {
        DSSDocument doc = new FileDocument(pdfPath.toFile());
        PDFAStructureValidator validator = new PDFAStructureValidator();
        PDFAValidationResult result = validator.validate(doc);
        if (result.isCompliant() != expectedCompliant) {
            throw new AssertionError("veraPDF PDF/A compliance mismatch: expected=" + expectedCompliant
                    + " actual=" + result.isCompliant()
                    + " profileId=" + result.getProfileId()
                    + " errors=" + result.getErrorMessages());
        }
        if (!expectedProfileSuffix.isEmpty()
                && (result.getProfileId() == null || !result.getProfileId().toLowerCase().contains(expectedProfileSuffix.toLowerCase()))) {
            throw new AssertionError("veraPDF profile mismatch: expected suffix=" + expectedProfileSuffix
                    + " actual=" + result.getProfileId());
        }
        System.out.println("PASS [" + label + "] veraPDF compliant=" + result.isCompliant()
                + " profile=" + result.getProfileId()
                + " errors=" + (result.getErrorMessages() != null ? result.getErrorMessages().size() : 0));
    }

    // =========================================================================
    // Mode 2: EU DSS 6.5.2 -> Firmica reverse generation
    // =========================================================================

    private static void runGenerate(String[] args) throws Exception {
        if (args.length != 10) {
            System.err.println(
                    "Usage: DssEidas2Interop generate <outDir> <ca.der> <ecCert.der> <ecKey.pk8.der> "
                            + "<ca.crl> <tsa.cnf> <tsa.pem> <tsa.key> <ca.pem>");
            System.exit(2);
        }
        Path outDir = Path.of(args[1]);
        Files.createDirectories(outDir);

        CertificateToken caCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(args[2])));
        CertificateToken ecCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(args[3])));
        PrivateKey ecKey = KeyFactory.getInstance("EC")
                .generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(args[4]))));
        byte[] crlDer = Files.readAllBytes(Path.of(args[5]));
        Path tsaConf = Path.of(args[6]);
        Path tsaCertPem = Path.of(args[7]);
        Path tsaKeyPem = Path.of(args[8]);
        Path caCertPem = Path.of(args[9]);

        Path sampleBinPath = outDir.resolve("input.bin");
        DSSDocument binDoc = new FileDocument(sampleBinPath.toFile());

        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(caCert);

        CRLSource staticCrlSource = (cert, issuer) -> {
            try {
                CRLValidity validity = CRLUtils.buildCRLValidity(CRLUtils.buildCRLBinary(crlDer), issuer);
                if (validity != null && validity.isValid()) {
                    CRLToken tok = new CRLToken(cert, validity);
                    tok.setExternalOrigin(RevocationOrigin.EXTERNAL);
                    return tok;
                }
            } catch (Exception ignored) {
            }
            return null;
        };

        CommonCertificateVerifier signingVerifier = new CommonCertificateVerifier(true);
        signingVerifier.setTrustedCertSources(trusted);
        signingVerifier.setCrlSource(staticCrlSource);
        signingVerifier.setOcspSource(null);
        signingVerifier.setAIASource(null);

        CommonCertificateVerifier offlineVerifier = new CommonCertificateVerifier(true);
        offlineVerifier.setTrustedCertSources(trusted);
        offlineVerifier.setCrlSource(null);
        offlineVerifier.setOcspSource(null);
        offlineVerifier.setAIASource(null);

        TSPSource tspSource = new LocalOpenSslTspSource(
                outDir.resolve("tsa-work"), tsaConf, tsaCertPem, tsaKeyPem, caCertPem);

        // Extract official EU DSS 6.5.2 eIDAS 2.0 XML policy files for Firmica policy-parser verification
        extractResource("/policy/qwac-constraint.xml", outDir.resolve("dss-qwac-constraint.xml"));
        extractResource("/policy/eaa-constraint.xml", outDir.resolve("dss-eaa-constraint.xml"));

        List<String> manifest = new ArrayList<>();

        // 1. CB-AdES-B-B (attached & detached), B-T, B-LT, B-LTA via CBAdESService
        CBAdESService cbades = new CBAdESService(signingVerifier);
        cbades.setTspSource(tspSource);

        DSSDocument cbB = signCbades(cbades, binDoc, ecCert, caCert, ecKey,
                SignatureLevel.CB_AdES_BASELINE_B, SignaturePackaging.ENVELOPING);
        recordCbades(manifest, outDir, offlineVerifier, "dss-cbades-b-att", "dss-cbades-b-att.cbor", cbB, null);

        DSSDocument cbBDet = signCbades(cbades, binDoc, ecCert, caCert, ecKey,
                SignatureLevel.CB_AdES_BASELINE_B, SignaturePackaging.DETACHED);
        recordCbades(manifest, outDir, offlineVerifier, "dss-cbades-b-det", "dss-cbades-b-det.cbor", cbBDet, sampleBinPath);

        DSSDocument cbT = signCbades(cbades, binDoc, ecCert, caCert, ecKey,
                SignatureLevel.CB_AdES_BASELINE_T, SignaturePackaging.ENVELOPING);
        recordCbades(manifest, outDir, offlineVerifier, "dss-cbades-t-att", "dss-cbades-t-att.cbor", cbT, null);

        DSSDocument cbLT = signCbades(cbades, binDoc, ecCert, caCert, ecKey,
                SignatureLevel.CB_AdES_BASELINE_LT, SignaturePackaging.ENVELOPING);
        recordCbades(manifest, outDir, offlineVerifier, "dss-cbades-lt-att", "dss-cbades-lt-att.cbor", cbLT, null);

        DSSDocument cbLTA = signCbades(cbades, binDoc, ecCert, caCert, ecKey,
                SignatureLevel.CB_AdES_BASELINE_LTA, SignaturePackaging.ENVELOPING);
        recordCbades(manifest, outDir, offlineVerifier, "dss-cbades-lta-att", "dss-cbades-lta-att.cbor", cbLTA, null);

        // 2. SD-JWT VC (`dc+sd-jwt`) via SDJWTService
        SDJWTService sdJwtService = new SDJWTService(signingVerifier);
        SDJWTPayloadParameters sdPayload = new SDJWTPayloadParameters();
        sdPayload.setIssuer("https://issuer.firmica.example");
        sdPayload.setVerifiableCredentialsType("urn:eu.europa.ec.eudi:pid:1");
        sdPayload.setDigestAlgorithm(DigestAlgorithm.SHA256);
        Date now = new Date();
        sdPayload.setNotBeforeDate(new Date(now.getTime() - 60_000L));
        sdPayload.setExpirationDate(new Date(now.getTime() + 86_400_000L));
        sdPayload.selectivelyDisclosable().setGivenName("Elena");
        sdPayload.selectivelyDisclosable().setFamilyName("Vazquez");
        sdPayload.setStatusList(1, "https://status.firmica.example/list.jwt");

        JAdESSignatureParameters sdSigParams = new JAdESSignatureParameters();
        sdSigParams.setSigningCertificate(ecCert);
        sdSigParams.setCertificateChain(List.of(ecCert, caCert));
        sdSigParams.setDigestAlgorithm(DigestAlgorithm.SHA256);
        sdSigParams.setSignatureLevel(SignatureLevel.JAdES_BASELINE_B);
        sdSigParams.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        sdSigParams.setJwsSerializationType(JWSSerializationType.COMPACT_SERIALIZATION);
        sdSigParams.setIncludeCertificateChain(true);

        ToBeSigned sdTbs = sdJwtService.getDataToSign(sdPayload, sdSigParams);
        SignatureValue sdSigVal = signKey(ecKey, "SHA256withECDSA", SignatureAlgorithm.ECDSA_SHA256, sdTbs);
        DSSDocument sdSigned = sdJwtService.signAttestation(sdPayload, sdSigParams, sdSigVal);
        DSSDocument sdIssued = sdJwtService.issueAttestation(sdSigned, sdPayload);

        // Self-check with DSS SDJWTCompactDocumentValidator
        SDJWTCompactDocumentValidator sdValidator = new SDJWTCompactDocumentValidator(sdIssued);
        sdValidator.setCertificateVerifier(offlineVerifier);
        Reports sdRep = sdValidator.validateDocument();
        if (sdRep.getDiagnosticData().getSignatures().isEmpty()
                || !sdRep.getDiagnosticData().getSignatures().get(0).isSignatureValid()) {
            throw new AssertionError("DSS self-check failed for generated SD-JWT");
        }
        Path sdPath = outDir.resolve("dss-generated.sdjwt");
        sdIssued.save(sdPath.toString());
        manifest.add("SD_JWT\tdss-sd-jwt-vc\t" + sdPath + "\t\tSD_JWT_VC\tVALID\t\t0");
        System.out.println("GENERATED [dss-sd-jwt-vc] bytes=" + Files.size(sdPath));

        // 3. ISO/IEC 18013-5 mdoc (`IssuerSigned`) via MdocService
        MdocService mdocService = new MdocService(signingVerifier);
        MdocPayloadParameters mdocPayload = new MdocPayloadParameters();
        mdocPayload.setDocType("eu.europa.ec.eudi.pid.1");
        mdocPayload.setDigestAlgorithm(DigestAlgorithm.SHA256);
        mdocPayload.setDeviceKey(ecCert);
        mdocPayload.setSigned(now);
        mdocPayload.setValidFrom(new Date(now.getTime() - 60_000L));
        mdocPayload.setValidUntil(new Date(now.getTime() + 86_400_000L));
        mdocPayload.selectivelyDisclosable().setGivenName("Elena");
        mdocPayload.selectivelyDisclosable().setFamilyName("Vazquez");

        CBAdESSignatureParameters mdocSigParams = new CBAdESSignatureParameters();
        mdocSigParams.setSigningCertificate(ecCert);
        mdocSigParams.setCertificateChain(List.of(ecCert, caCert));
        mdocSigParams.setDigestAlgorithm(DigestAlgorithm.SHA256);
        mdocSigParams.setSignatureLevel(SignatureLevel.CB_AdES_BASELINE_B);
        mdocSigParams.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        mdocSigParams.setCoseStructureType(COSEStructureType.COSE_SIGN1);
        mdocSigParams.setTagged(Boolean.FALSE);
        mdocSigParams.setIncludeCertificateChain(true);

        ToBeSigned mdocTbs = mdocService.getDataToSign(mdocPayload, mdocSigParams);
        SignatureValue mdocSigVal = signKey(ecKey, "SHA256withECDSA", SignatureAlgorithm.ECDSA_SHA256, mdocTbs);
        DSSDocument mdocSigned = mdocService.signAttestation(mdocPayload, mdocSigParams, mdocSigVal);
        DSSDocument mdocIssued = mdocService.issueAttestation(mdocSigned, mdocPayload);

        MdocIssuerSignedDocumentValidator mdocValidator = new MdocIssuerSignedDocumentValidator(mdocIssued);
        mdocValidator.setCertificateVerifier(offlineVerifier);
        Reports mdocRep = mdocValidator.validateDocument();
        if (mdocRep.getDiagnosticData().getSignatures().isEmpty()
                || !mdocRep.getDiagnosticData().getSignatures().get(0).isSignatureValid()) {
            throw new AssertionError("DSS self-check failed for generated mdoc");
        }
        Path mdocPath = outDir.resolve("dss-generated.mdoc.cbor");
        mdocIssued.save(mdocPath.toString());
        manifest.add("MDOC\tdss-mdoc-pid\t" + mdocPath + "\t\tMDOC_ISSUER_SIGNED\tVALID\t\t0");
        System.out.println("GENERATED [dss-mdoc-pid] bytes=" + Files.size(mdocPath));

        Files.write(outDir.resolve("eidas2-generated-manifest.tsv"), manifest, StandardCharsets.UTF_8);
        System.out.println("EU DSS 6.5.2 eIDAS 2.0 reverse-interop generator produced " + manifest.size() + " artifacts");
    }

    private static DSSDocument signCbades(
            CBAdESService service,
            DSSDocument doc,
            CertificateToken cert,
            CertificateToken ca,
            PrivateKey key,
            SignatureLevel level,
            SignaturePackaging packaging) throws Exception {
        CBAdESSignatureParameters params = new CBAdESSignatureParameters();
        params.setSigningCertificate(cert);
        params.setCertificateChain(List.of(cert, ca));
        params.setDigestAlgorithm(DigestAlgorithm.SHA256);
        params.setSignatureLevel(level);
        params.setSignaturePackaging(packaging);
        if (packaging == SignaturePackaging.DETACHED) {
            params.setSigDMechanism(SigDMechanism.NO_SIG_D);
        }
        params.setCoseStructureType(COSEStructureType.COSE_SIGN1);
        params.setTagged(Boolean.TRUE);
        params.setIncludeCertificateChain(true);
        ToBeSigned tbs = service.getDataToSign(doc, params);
        SignatureValue sv = signKey(key, "SHA256withECDSA", SignatureAlgorithm.ECDSA_SHA256, tbs);
        return service.signDocument(doc, params, sv);
    }

    private static void recordCbades(
            List<String> manifest,
            Path outDir,
            CommonCertificateVerifier offlineVerifier,
            String label,
            String filename,
            DSSDocument signedDoc,
            Path detachedDoc) throws Exception {
        Path outFile = outDir.resolve(filename);
        signedDoc.save(outFile.toString());

        COSEDocumentValidator validator = new COSEDocumentValidator(new FileDocument(outFile.toFile()));
        validator.setCertificateVerifier(offlineVerifier);
        if (detachedDoc != null) {
            validator.setDetachedContents(Collections.singletonList(new FileDocument(detachedDoc.toFile())));
        }
        Reports reports = validator.validateDocument();
        SimpleReport simple = reports.getSimpleReport();
        DiagnosticData diag = reports.getDiagnosticData();
        String sigId = simple.getFirstSignatureId();
        SignatureWrapper sw = diag.getSignatureById(sigId);
        if (!sw.isSignatureIntact() || !sw.isSignatureValid()) {
            throw new AssertionError("DSS self-check failed for " + label);
        }
        Indication ind = simple.getIndication(sigId);
        SubIndication sub = simple.getSubIndication(sigId);
        Date bst = simple.getBestSignatureTime(sigId);
        long bstEpoch = bst != null ? bst.getTime() / 1000L : 0L;
        String formatName = sw.getSignatureFormat() != null ? sw.getSignatureFormat().name() : "UNKNOWN";
        manifest.add(String.join("\t",
                "CBADES",
                label,
                outFile.toString(),
                detachedDoc != null ? detachedDoc.toString() : "",
                formatName,
                ind != null ? ind.name() : "",
                sub != null ? sub.name() : "",
                Long.toString(bstEpoch)));
        System.out.println("GENERATED [" + label + "] format=" + formatName
                + " ind=" + ind + (sub != null ? "/" + sub : ""));
    }

    private static void extractResource(String resourcePath, Path dest) throws Exception {
        try (var in = DssEidas2Interop.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                throw new AssertionError("Missing DSS classpath resource: " + resourcePath);
            }
            Files.write(dest, in.readAllBytes());
        }
    }

    private static SignatureValue signKey(
            PrivateKey key, String jcaAlg, SignatureAlgorithm dssAlg, ToBeSigned tbs) throws Exception {
        Signature sig = Signature.getInstance(jcaAlg, BouncyCastleProvider.PROVIDER_NAME);
        sig.initSign(key);
        sig.update(tbs.getBytes());
        return new SignatureValue(dssAlg, sig.sign());
    }

    private static final class OfflineAdvancedDataLoader implements AdvancedDataLoader {
        private static final long serialVersionUID = 1L;
        private final Map<String, ResponseEnvelope> responses;

        OfflineAdvancedDataLoader(Map<String, ResponseEnvelope> responses) {
            this.responses = responses;
        }

        @Override
        public ResponseEnvelope requestGet(String url) {
            ResponseEnvelope env = responses.get(url);
            if (env == null) {
                throw new DSSException("Offline loader has no fixture for URL: " + url);
            }
            return env;
        }

        @Override
        public ResponseEnvelope requestGet(String url, boolean includeResponseDetails) {
            return requestGet(url);
        }

        @Override
        public ResponseEnvelope requestGet(String url, boolean includeResponseDetails, boolean includeBody) {
            return requestGet(url);
        }

        @Override
        public ResponseEnvelope requestPost(String url, byte[] content) {
            throw new UnsupportedOperationException("POST not supported in offline QWAC interop loader");
        }

        @Override
        public ResponseEnvelope requestPost(String url, byte[] content, boolean includeResponseDetails) {
            throw new UnsupportedOperationException("POST not supported in offline QWAC interop loader");
        }

        @Override
        public ResponseEnvelope requestPost(
                String url, byte[] content, boolean includeResponseDetails, boolean includeBody) {
            throw new UnsupportedOperationException("POST not supported in offline QWAC interop loader");
        }

        @Override
        public byte[] get(String url) {
            return requestGet(url).getResponseBody();
        }

        @Override
        public DataLoader.DataAndUrl get(List<String> urlStrings) {
            for (String u : urlStrings) {
                ResponseEnvelope env = responses.get(u);
                if (env != null) {
                    return new DataLoader.DataAndUrl(u, env.getResponseBody());
                }
            }
            throw new DSSException("Offline loader has no fixture for URLs: " + urlStrings);
        }

        @Override
        public byte[] post(String url, byte[] content) {
            throw new UnsupportedOperationException("POST not supported in offline QWAC interop loader");
        }

        @Override
        public void setContentType(String contentType) {
            // no-op
        }
    }

    private static final class LocalOpenSslTspSource implements TSPSource {
        private static final long serialVersionUID = 1L;
        private final Path workDir;
        private final Path tsaConf;
        private final Path tsaCertPem;
        private final Path tsaKeyPem;
        private final Path caCertPem;
        private final AtomicInteger counter = new AtomicInteger(1);

        LocalOpenSslTspSource(Path workDir, Path tsaConf, Path tsaCertPem, Path tsaKeyPem, Path caCertPem)
                throws Exception {
            this.workDir = workDir;
            this.tsaConf = tsaConf;
            this.tsaCertPem = tsaCertPem;
            this.tsaKeyPem = tsaKeyPem;
            this.caCertPem = caCertPem;
            Files.createDirectories(workDir);
        }

        @Override
        public TimestampBinary getTimeStampResponse(DigestAlgorithm digestAlgorithm, byte[] digest)
                throws DSSException {
            try {
                int id = counter.getAndIncrement();
                Path tsq = workDir.resolve("e2_req_" + id + ".tsq");
                Path tsr = workDir.resolve("e2_resp_" + id + ".tsr");
                String osslDigest = switch (digestAlgorithm) {
                    case SHA256 -> "-sha256";
                    case SHA384 -> "-sha384";
                    case SHA512 -> "-sha512";
                    default -> throw new IllegalArgumentException("Unsupported TSA digest: " + digestAlgorithm);
                };
                String digestHex = HexFormat.of().formatHex(digest);
                runCmd("openssl", "ts", "-query", osslDigest, "-digest", digestHex, "-cert", "-no_nonce",
                        "-out", tsq.toString());
                runCmd("openssl", "ts", "-reply", "-config", tsaConf.toString(),
                        "-queryfile", tsq.toString(),
                        "-signer", tsaCertPem.toString(),
                        "-inkey", tsaKeyPem.toString(),
                        "-chain", caCertPem.toString(),
                        "-out", tsr.toString());
                byte[] respDer = Files.readAllBytes(tsr);
                org.bouncycastle.tsp.TimeStampResponse resp = new org.bouncycastle.tsp.TimeStampResponse(respDer);
                if (resp.getTimeStampToken() == null) {
                    throw new DSSException("OpenSSL TSA returned no TimeStampToken");
                }
                return new TimestampBinary(resp.getTimeStampToken().getEncoded());
            } catch (Exception e) {
                throw new DSSException("Local OpenSSL TSA failed: " + e.getMessage(), e);
            }
        }

        private static void runCmd(String... cmd) throws Exception {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            int code = p.waitFor();
            if (code != 0) {
                throw new IllegalStateException(
                        "Command failed (" + code + "): " + String.join(" ", cmd) + "\n" + out);
            }
        }
    }
}
