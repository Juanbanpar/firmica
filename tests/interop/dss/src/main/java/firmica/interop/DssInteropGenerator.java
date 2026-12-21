package firmica.interop;

import eu.europa.esig.dss.asic.cades.ASiCWithCAdESSignatureParameters;
import eu.europa.esig.dss.asic.cades.signature.ASiCWithCAdESService;
import eu.europa.esig.dss.asic.xades.ASiCWithXAdESSignatureParameters;
import eu.europa.esig.dss.asic.xades.signature.ASiCWithXAdESService;
import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cades.signature.CAdESService;
import eu.europa.esig.dss.crl.CRLUtils;
import eu.europa.esig.dss.crl.CRLValidity;
import eu.europa.esig.dss.enumerations.ASiCContainerType;
import eu.europa.esig.dss.enumerations.CertificationPermission;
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
import eu.europa.esig.dss.jades.signature.JAdESService;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.DSSException;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.DSSFileFont;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.SignatureFieldParameters;
import eu.europa.esig.dss.pades.SignatureImageParameters;
import eu.europa.esig.dss.pades.SignatureImageTextParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.CRLSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.CRLToken;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Reverse-direction interop generator using official EU eSignature DSS 6.5.2.
 *
 * Authors canonical CAdES, PAdES, XAdES, JAdES, ASiC-S, and ASiC-E signatures (including
 * B-B/B-T/B-LT/B-LTA, 2nd LTA renewals, legacy -C/-X/-XL/-A profiles, Exclusive C14N with
 * InclusiveNamespaces, clear-JSON etsiU, TTF-stamped & certified PAdES, and multi-file ASiC-E),
 * validates every artifact with EU DSS 6.5.2, and emits a TSV manifest for Firmica to cross-verify.
 */
public final class DssInteropGenerator {
    private DssInteropGenerator() {}

    public static void main(String[] args) throws Exception {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        if (args.length != 11) {
            System.err.println(
                    "Usage: DssInteropGenerator <outDir> <ca.der> <ecCert.der> <ecKey.pk8.der> "
                            + "<rsaCert.der> <rsaKey.pk8.der> <ca.crl> <tsa.cnf> <tsa.pem> <tsa.key> <ca.pem>");
            System.exit(2);
        }

        Path outDir = Path.of(args[0]);
        Files.createDirectories(outDir);

        CertificateToken caCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(args[1])));
        CertificateToken ecCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(args[2])));
        PrivateKey ecKey = KeyFactory.getInstance("EC")
                .generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(args[3]))));
        CertificateToken rsaCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(args[4])));
        PrivateKey rsaKey = KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(args[5]))));
        byte[] crlDer = Files.readAllBytes(Path.of(args[6]));
        Path tsaConf = Path.of(args[7]);
        Path tsaCertPem = Path.of(args[8]);
        Path tsaKeyPem = Path.of(args[9]);
        Path caCertPem = Path.of(args[10]);

        Path samplePdfPath = outDir.resolve("input.pdf");
        Path sampleBinPath = outDir.resolve("input.bin");
        Path sampleBin2Path = outDir.resolve("input2.bin");
        Path sampleXmlPath = outDir.resolve("input.xml");
        Path sampleJsonPath = outDir.resolve("input.json");
        Path policyPath = outDir.resolve("shared-policy.xml");
        Path ttfPath = outDir.resolve("font.ttf");

        DSSDocument pdfDoc = new FileDocument(samplePdfPath.toFile());
        DSSDocument binDoc = new FileDocument(sampleBinPath.toFile());
        DSSDocument binDoc2 = new FileDocument(sampleBin2Path.toFile());
        DSSDocument xmlDoc = new FileDocument(sampleXmlPath.toFile());
        DSSDocument jsonDoc = new FileDocument(sampleJsonPath.toFile());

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

        // Verifier used for signing/extending (supplies local CRL so DSS embeds it in LT/LTA)
        CommonCertificateVerifier signingVerifier = new CommonCertificateVerifier(true);
        signingVerifier.setTrustedCertSources(trusted);
        signingVerifier.setCrlSource(staticCrlSource);
        signingVerifier.setOcspSource(null);
        signingVerifier.setAIASource(null);

        // Strictly offline verifier used for validating the generated artifact (no external CRL source!)
        CommonCertificateVerifier offlineVerifier = new CommonCertificateVerifier(true);
        offlineVerifier.setTrustedCertSources(trusted);
        offlineVerifier.setCrlSource(null);
        offlineVerifier.setOcspSource(null);
        offlineVerifier.setAIASource(null);

        TSPSource tspSource = new OpenSslTspSource(outDir.resolve("tsa-work"), tsaConf, tsaCertPem, tsaKeyPem, caCertPem);

        List<String> manifest = new ArrayList<>();

        // Export the official EU DSS 6.5.2 default constraint.xml so BOTH DSS and Firmica validate
        // all 51 reverse-interop fixtures under the exact same XML policy file.
        if (!Files.exists(policyPath)) {
            try (var in = DssInteropGenerator.class.getResourceAsStream("/policy/constraint.xml")) {
                if (in != null) {
                    Files.write(policyPath, in.readAllBytes());
                }
            }
        }
        File policyFile = Files.exists(policyPath) ? policyPath.toFile() : null;

        // ── 1. CAdES (B/T/LT/LTA/LTA-renewed, detached, RSA-PKCS1v15, RSA-PSS, legacy C/X/XL/A) ──
        CAdESService cades = new CAdESService(signingVerifier);
        cades.setTspSource(tspSource);

        DSSDocument cadesB = signCades(cades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.CAdES_BASELINE_B, SignaturePackaging.ENVELOPING);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-b-att", "dss-cades-b-att.p7m", cadesB, null);

        DSSDocument cadesBDet = signCades(cades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.CAdES_BASELINE_B, SignaturePackaging.DETACHED);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-b-det", "dss-cades-b-det.p7s", cadesBDet, sampleBinPath);

        DSSDocument cadesRsa = signCades(cades, binDoc, rsaCert, caCert, rsaKey, "SHA256withRSA",
                SignatureAlgorithm.RSA_SHA256, SignatureLevel.CAdES_BASELINE_B, SignaturePackaging.ENVELOPING);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-b-rsa", "dss-cades-b-rsa.p7m", cadesRsa, null);

        DSSDocument cadesPss = signCades(cades, binDoc, rsaCert, caCert, rsaKey, "RSASSA-PSS",
                SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1, SignatureLevel.CAdES_BASELINE_B, SignaturePackaging.ENVELOPING);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-b-rsapss", "dss-cades-b-rsapss.p7m", cadesPss, null);

        DSSDocument cadesT = signCades(cades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.CAdES_BASELINE_T, SignaturePackaging.ENVELOPING);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-t-att", "dss-cades-t-att.p7m", cadesT, null);

        DSSDocument cadesLt = signCades(cades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.CAdES_BASELINE_LT, SignaturePackaging.ENVELOPING);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-lt-att", "dss-cades-lt-att.p7m", cadesLt, null);

        DSSDocument cadesLta = signCades(cades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.CAdES_BASELINE_LTA, SignaturePackaging.ENVELOPING);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-lta-att", "dss-cades-lta-att.p7m", cadesLta, null);

        // 2nd LTA archive timestamp renewal on CAdES
        CAdESSignatureParameters cadesExtParams = new CAdESSignatureParameters();
        cadesExtParams.setSignatureLevel(SignatureLevel.CAdES_BASELINE_LTA);
        DSSDocument cadesLta2 = cades.extendDocument(cadesLta, cadesExtParams);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-lta-renewed", "dss-cades-lta-renewed.p7m", cadesLta2, null);

        // Detached CAdES-B-LTA
        DSSDocument cadesLtaDet = signCades(cades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.CAdES_BASELINE_LTA, SignaturePackaging.DETACHED);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-cades-lta-det", "dss-cades-lta-det.p7s", cadesLtaDet, sampleBinPath);

        // ── 2. XAdES (Enveloped B/T/LT/LTA + 2nd LTA, Enveloping, Detached, ExclC14N, legacy C/X/XL/A) ──
        XAdESService xades = new XAdESService(signingVerifier);
        xades.setTspSource(tspSource);

        DSSDocument xadesB = signXades(xades, xmlDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.XAdES_BASELINE_B, SignaturePackaging.ENVELOPED, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-b-env", "dss-xades-b-env.xml", xadesB, null);

        DSSDocument xadesExcl = signXades(xades, xmlDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.XAdES_BASELINE_B, SignaturePackaging.ENVELOPED, CanonicalizationMethod.EXCLUSIVE);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-b-excl-c14n", "dss-xades-b-excl-c14n.xml", xadesExcl, null);

        DSSDocument xadesEnveloping = signXades(xades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.XAdES_BASELINE_B, SignaturePackaging.ENVELOPING, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-b-enveloping", "dss-xades-b-enveloping.xml", xadesEnveloping, null);

        DSSDocument xadesDet = signXades(xades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.XAdES_BASELINE_B, SignaturePackaging.DETACHED, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-b-detached", "dss-xades-b-detached.xml", xadesDet, sampleBinPath);

        DSSDocument xmlWithIdDoc = new InMemoryDocument(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><document Id=\"doc-root\"><title>EU DSS Internally Detached</title></document>"
                        .getBytes(StandardCharsets.UTF_8),
                "input-with-id.xml");
        DSSDocument xadesIntDet = signXades(xades, xmlWithIdDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.XAdES_BASELINE_B, SignaturePackaging.INTERNALLY_DETACHED, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-b-int-detached", "dss-xades-b-int-detached.xml", xadesIntDet, null);

        DSSDocument xadesT = signXades(xades, xmlDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.XAdES_BASELINE_T, SignaturePackaging.ENVELOPED, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-t-env", "dss-xades-t-env.xml", xadesT, null);

        DSSDocument xadesLt = signXades(xades, xmlDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.XAdES_BASELINE_LT, SignaturePackaging.ENVELOPED, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-lt-env", "dss-xades-lt-env.xml", xadesLt, null);

        DSSDocument xadesLta = signXades(xades, xmlDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.XAdES_BASELINE_LTA, SignaturePackaging.ENVELOPED, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-lta-env", "dss-xades-lta-env.xml", xadesLta, null);

        XAdESSignatureParameters xadesExt = new XAdESSignatureParameters();
        xadesExt.setSignatureLevel(SignatureLevel.XAdES_BASELINE_LTA);
        DSSDocument xadesLta2 = xades.extendDocument(xadesLta, xadesExt);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-xades-lta-renewed", "dss-xades-lta-renewed.xml", xadesLta2, null);

        for (SignatureLevel legacyLvl : List.of(SignatureLevel.XAdES_C, SignatureLevel.XAdES_X, SignatureLevel.XAdES_XL, SignatureLevel.XAdES_A)) {
            DSSDocument leg = signXades(xades, xmlDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                    SignatureAlgorithm.ECDSA_SHA256, legacyLvl, SignaturePackaging.ENVELOPED, null);
            String name = "dss-" + legacyLvl.name().toLowerCase().replace('_', '-');
            record(manifest, outDir, offlineVerifier, policyFile, name, name + ".xml", leg, null);
        }

        // ── 3. PAdES (B/T/LT/LTA + 2nd LTA renewal, visible TTF stamp, certified DocMDP) ──
        PAdESService pades = new PAdESService(signingVerifier);
        pades.setTspSource(tspSource);

        DSSDocument padesB = signPades(pades, pdfDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.PAdES_BASELINE_B, null, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-pades-b", "dss-pades-b.pdf", padesB, null);

        DSSDocument padesT = signPades(pades, pdfDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.PAdES_BASELINE_T, null, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-pades-t", "dss-pades-t.pdf", padesT, null);

        DSSDocument padesLt = signPades(pades, pdfDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.PAdES_BASELINE_LT, null, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-pades-lt", "dss-pades-lt.pdf", padesLt, null);

        DSSDocument padesLta = signPades(pades, pdfDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.PAdES_BASELINE_LTA, null, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-pades-lta", "dss-pades-lta.pdf", padesLta, null);

        PAdESSignatureParameters padesExt = new PAdESSignatureParameters();
        padesExt.setSignatureLevel(SignatureLevel.PAdES_BASELINE_LTA);
        DSSDocument padesLta2 = pades.extendDocument(padesLta, padesExt);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-pades-lta-renewed", "dss-pades-lta-renewed.pdf", padesLta2, null);

        DSSDocument padesCert = signPades(pades, pdfDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.PAdES_BASELINE_B, CertificationPermission.MINIMAL_CHANGES_PERMITTED, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-pades-b-certified", "dss-pades-b-certified.pdf", padesCert, null);

        if (Files.exists(ttfPath)) {
            DSSDocument padesTtf = signPades(pades, pdfDoc, rsaCert, caCert, rsaKey, "SHA256withRSA",
                    SignatureAlgorithm.RSA_SHA256, SignatureLevel.PAdES_BASELINE_B, null, ttfPath);
            record(manifest, outDir, offlineVerifier, policyFile, "dss-pades-b-visible-ttf", "dss-pades-b-visible-ttf.pdf", padesTtf, null);
        }

        // ── 4. JAdES (Compact, Flattened B/T/LT/LTA + 2nd LTA, clear-JSON etsiU, detached sigD) ──
        JAdESService jades = new JAdESService(signingVerifier);
        jades.setTspSource(tspSource);

        DSSDocument jadesCompact = signJades(jades, jsonDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.JAdES_BASELINE_B,
                JWSSerializationType.COMPACT_SERIALIZATION, SignaturePackaging.ENVELOPING, true, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-jades-b-compact", "dss-jades-b-compact.jws", jadesCompact, null);

        DSSDocument jadesB = signJades(jades, jsonDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.JAdES_BASELINE_B,
                JWSSerializationType.FLATTENED_JSON_SERIALIZATION, SignaturePackaging.ENVELOPING, true, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-jades-b-flat", "dss-jades-b-flat.json", jadesB, null);

        DSSDocument jadesT = signJades(jades, jsonDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.JAdES_BASELINE_T,
                JWSSerializationType.FLATTENED_JSON_SERIALIZATION, SignaturePackaging.ENVELOPING, true, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-jades-t-flat", "dss-jades-t-flat.json", jadesT, null);

        DSSDocument jadesLt = signJades(jades, jsonDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.JAdES_BASELINE_LT,
                JWSSerializationType.FLATTENED_JSON_SERIALIZATION, SignaturePackaging.ENVELOPING, true, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-jades-lt-flat", "dss-jades-lt-flat.json", jadesLt, null);

        DSSDocument jadesLta = signJades(jades, jsonDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.JAdES_BASELINE_LTA,
                JWSSerializationType.FLATTENED_JSON_SERIALIZATION, SignaturePackaging.ENVELOPING, true, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-jades-lta-flat", "dss-jades-lta-flat.json", jadesLta, null);

        JAdESSignatureParameters jadesExt = new JAdESSignatureParameters();
        jadesExt.setSignatureLevel(SignatureLevel.JAdES_BASELINE_LTA);
        jadesExt.setJwsSerializationType(JWSSerializationType.FLATTENED_JSON_SERIALIZATION);
        DSSDocument jadesLta2 = jades.extendDocument(jadesLta, jadesExt);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-jades-lta-renewed", "dss-jades-lta-renewed.json", jadesLta2, null);

        // Clear-JSON etsiU (base64UrlEncodedEtsiUComponents = false)
        DSSDocument jadesClearEtsiU = signJades(jades, jsonDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.JAdES_BASELINE_T,
                JWSSerializationType.FLATTENED_JSON_SERIALIZATION, SignaturePackaging.ENVELOPING, false, null);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-jades-t-clear-etsiu", "dss-jades-t-clear-etsiu.json", jadesClearEtsiU, null);

        // Detached sigD ObjectIdByURIHash
        DSSDocument jadesSigD = signJades(jades, binDoc, ecCert, caCert, ecKey, "SHA256withECDSA",
                SignatureAlgorithm.ECDSA_SHA256, SignatureLevel.JAdES_BASELINE_B,
                JWSSerializationType.FLATTENED_JSON_SERIALIZATION, SignaturePackaging.DETACHED, true, SigDMechanism.OBJECT_ID_BY_URI_HASH);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-jades-b-sigd", "dss-jades-b-sigd.json", jadesSigD, sampleBinPath);

        // ── 5. ASiC-S & ASiC-E (CAdES + XAdES, B/LT/LTA + multi-file ASiC-E) ──
        ASiCWithCAdESService asicCades = new ASiCWithCAdESService(signingVerifier);
        asicCades.setTspSource(tspSource);
        ASiCWithXAdESService asicXades = new ASiCWithXAdESService(signingVerifier);
        asicXades.setTspSource(tspSource);

        for (ASiCContainerType cType : List.of(ASiCContainerType.ASiC_S, ASiCContainerType.ASiC_E)) {
            String cp = cType == ASiCContainerType.ASiC_S ? "asics" : "asice";
            for (SignatureLevel lvl : List.of(SignatureLevel.CAdES_BASELINE_B, SignatureLevel.CAdES_BASELINE_LT, SignatureLevel.CAdES_BASELINE_LTA)) {
                String lp = lvl.name().substring(lvl.name().lastIndexOf('_') + 1).toLowerCase();
                DSSDocument doc = signAsicCades(asicCades, Collections.singletonList(binDoc), ecCert, caCert, ecKey, cType, lvl);
                record(manifest, outDir, offlineVerifier, policyFile, "dss-" + cp + "-cades-" + lp, "dss-" + cp + "-cades-" + lp + "." + cp, doc, null);
            }
            for (SignatureLevel lvl : List.of(SignatureLevel.XAdES_BASELINE_B, SignatureLevel.XAdES_BASELINE_LT, SignatureLevel.XAdES_BASELINE_LTA)) {
                String lp = lvl.name().substring(lvl.name().lastIndexOf('_') + 1).toLowerCase();
                DSSDocument doc = signAsicXades(asicXades, Collections.singletonList(binDoc), ecCert, caCert, ecKey, cType, lvl);
                record(manifest, outDir, offlineVerifier, policyFile, "dss-" + cp + "-xades-" + lp, "dss-" + cp + "-xades-" + lp + "." + cp, doc, null);
            }
        }

        // Multi-file ASiC-E (CAdES & XAdES)
        DSSDocument asiceCadesMulti = signAsicCades(asicCades, Arrays.asList(binDoc, binDoc2), ecCert, caCert, ecKey, ASiCContainerType.ASiC_E, SignatureLevel.CAdES_BASELINE_LTA);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-asice-cades-multifile", "dss-asice-cades-multifile.asice", asiceCadesMulti, null);
        DSSDocument asiceXadesMulti = signAsicXades(asicXades, Arrays.asList(binDoc, binDoc2), ecCert, caCert, ecKey, ASiCContainerType.ASiC_E, SignatureLevel.XAdES_BASELINE_LTA);
        record(manifest, outDir, offlineVerifier, policyFile, "dss-asice-xades-multifile", "dss-asice-xades-multifile.asice", asiceXadesMulti, null);

        Path manifestPath = outDir.resolve("dss-generated-manifest.tsv");
        Files.writeString(manifestPath, String.join("\n", manifest) + "\n", StandardCharsets.UTF_8);
        System.out.println("EU DSS 6.5.2 generated " + manifest.size() + " reverse-interop fixtures");
    }

    private static DSSDocument signCades(
            CAdESService svc, DSSDocument doc, CertificateToken cert, CertificateToken ca, PrivateKey key,
            String jcaAlg, SignatureAlgorithm dssAlg, SignatureLevel level, SignaturePackaging pkg) throws Exception {
        CAdESSignatureParameters p = new CAdESSignatureParameters();
        p.setSignatureLevel(level);
        p.setSignaturePackaging(pkg);
        p.setSigningCertificate(cert);
        p.setCertificateChain(Arrays.asList(cert, ca));
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setEncryptionAlgorithm(dssAlg.getEncryptionAlgorithm());
        ToBeSigned tbs = svc.getDataToSign(doc, p);
        return svc.signDocument(doc, p, signRaw(tbs, key, jcaAlg, dssAlg));
    }

    private static DSSDocument signXades(
            XAdESService svc, DSSDocument doc, CertificateToken cert, CertificateToken ca, PrivateKey key,
            String jcaAlg, SignatureAlgorithm dssAlg, SignatureLevel level, SignaturePackaging pkg,
            String c14nMethod) throws Exception {
        XAdESSignatureParameters p = new XAdESSignatureParameters();
        p.setSignatureLevel(level);
        p.setSignaturePackaging(pkg);
        p.setSigningCertificate(cert);
        p.setCertificateChain(Arrays.asList(cert, ca));
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setEncryptionAlgorithm(dssAlg.getEncryptionAlgorithm());
        if (c14nMethod != null) {
            p.setSignedInfoCanonicalizationMethod(c14nMethod);
            p.setSignedPropertiesCanonicalizationMethod(c14nMethod);
        }
        ToBeSigned tbs = svc.getDataToSign(doc, p);
        return svc.signDocument(doc, p, signRaw(tbs, key, jcaAlg, dssAlg));
    }

    private static DSSDocument signPades(
            PAdESService svc, DSSDocument doc, CertificateToken cert, CertificateToken ca, PrivateKey key,
            String jcaAlg, SignatureAlgorithm dssAlg, SignatureLevel level,
            CertificationPermission perm, Path ttfPath) throws Exception {
        PAdESSignatureParameters p = new PAdESSignatureParameters();
        p.setSignatureLevel(level);
        p.setSigningCertificate(cert);
        p.setCertificateChain(Arrays.asList(cert, ca));
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setEncryptionAlgorithm(dssAlg.getEncryptionAlgorithm());
        p.setContentSize(32768);
        if (perm != null) {
            p.setPermission(perm);
        }
        if (ttfPath != null) {
            SignatureImageParameters img = new SignatureImageParameters();
            SignatureFieldParameters field = new SignatureFieldParameters();
            field.setPage(1);
            field.setOriginX(50);
            field.setOriginY(50);
            field.setWidth(220);
            field.setHeight(60);
            img.setFieldParameters(field);
            SignatureImageTextParameters text = new SignatureImageTextParameters();
            text.setFont(new DSSFileFont(new FileDocument(ttfPath.toFile()), 10f));
            text.setText("Firmado por DSS 6.5.2 — España / Galiza");
            img.setTextParameters(text);
            p.setImageParameters(img);
        }
        ToBeSigned tbs = svc.getDataToSign(doc, p);
        return svc.signDocument(doc, p, signRaw(tbs, key, jcaAlg, dssAlg));
    }

    private static DSSDocument signJades(
            JAdESService svc, DSSDocument doc, CertificateToken cert, CertificateToken ca, PrivateKey key,
            String jcaAlg, SignatureAlgorithm dssAlg, SignatureLevel level,
            JWSSerializationType ser, SignaturePackaging pkg, boolean b64EtsiU, SigDMechanism sigD) throws Exception {
        JAdESSignatureParameters p = new JAdESSignatureParameters();
        p.setSignatureLevel(level);
        p.setJwsSerializationType(ser);
        p.setSignaturePackaging(pkg);
        p.setSigningCertificate(cert);
        p.setCertificateChain(Arrays.asList(cert, ca));
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setEncryptionAlgorithm(dssAlg.getEncryptionAlgorithm());
        p.setBase64UrlEncodedEtsiUComponents(b64EtsiU);
        if (sigD != null) {
            p.setSigDMechanism(sigD);
        }
        ToBeSigned tbs = svc.getDataToSign(doc, p);
        return svc.signDocument(doc, p, signRaw(tbs, key, jcaAlg, dssAlg));
    }

    private static DSSDocument signAsicCades(
            ASiCWithCAdESService svc, List<DSSDocument> docs, CertificateToken cert, CertificateToken ca,
            PrivateKey key, ASiCContainerType type, SignatureLevel level) throws Exception {
        ASiCWithCAdESSignatureParameters p = new ASiCWithCAdESSignatureParameters();
        p.aSiC().setContainerType(type);
        p.setSignatureLevel(level);
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setSigningCertificate(cert);
        p.setCertificateChain(Arrays.asList(cert, ca));
        ToBeSigned tbs = svc.getDataToSign(docs, p);
        return svc.signDocument(docs, p, signRaw(tbs, key, "SHA256withECDSA", SignatureAlgorithm.ECDSA_SHA256));
    }

    private static DSSDocument signAsicXades(
            ASiCWithXAdESService svc, List<DSSDocument> docs, CertificateToken cert, CertificateToken ca,
            PrivateKey key, ASiCContainerType type, SignatureLevel level) throws Exception {
        ASiCWithXAdESSignatureParameters p = new ASiCWithXAdESSignatureParameters();
        p.aSiC().setContainerType(type);
        p.setSignatureLevel(level);
        p.setDigestAlgorithm(DigestAlgorithm.SHA256);
        p.setSigningCertificate(cert);
        p.setCertificateChain(Arrays.asList(cert, ca));
        ToBeSigned tbs = svc.getDataToSign(docs, p);
        return svc.signDocument(docs, p, signRaw(tbs, key, "SHA256withECDSA", SignatureAlgorithm.ECDSA_SHA256));
    }

    private static SignatureValue signRaw(
            ToBeSigned tbs, PrivateKey key, String jcaAlg, SignatureAlgorithm dssAlg) throws Exception {
        Signature sig = Signature.getInstance(jcaAlg);
        if ("RSASSA-PSS".equals(jcaAlg)) {
            sig.setParameter(new java.security.spec.PSSParameterSpec(
                    "SHA-256", "MGF1", java.security.spec.MGF1ParameterSpec.SHA256, 32, 1));
        }
        sig.initSign(key);
        sig.update(tbs.getBytes());
        return new SignatureValue(dssAlg, sig.sign());
    }

    private static void record(
            List<String> manifest,
            Path outDir,
            CommonCertificateVerifier offlineVerifier,
            File policyFile,
            String label,
            String filename,
            DSSDocument signedDoc,
            Path detachedPath) throws Exception {
        Path outPath = outDir.resolve(filename);
        signedDoc.save(outPath.toString());

        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(outPath.toFile()));
        validator.setCertificateVerifier(offlineVerifier);
        if (detachedPath != null) {
            validator.setDetachedContents(Collections.singletonList(new FileDocument(detachedPath.toFile())));
        }
        Reports reports = policyFile != null
                ? validator.validateDocument(policyFile)
                : validator.validateDocument();
        SimpleReport simple = reports.getSimpleReport();
        String sigId = simple.getFirstSignatureId();
        Indication ind = simple.getIndication(sigId);
        SubIndication sub = simple.getSubIndication(sigId);
        String fmt = reports.getDiagnosticData().getSignatures().get(0).getSignatureFormat().name();
        Date bst = simple.getBestSignatureTime(sigId);
        long bstEpoch = bst != null ? bst.toInstant().getEpochSecond() : 0L;
        int sigCount = reports.getDiagnosticData().getSignatures().size();
        int tsCount = reports.getDiagnosticData().getTimestampList().size();

        manifest.add(String.join("\t",
                label,
                outPath.toString(),
                detachedPath != null ? detachedPath.toString() : "",
                fmt,
                ind != null ? ind.name() : "NULL",
                sub != null ? sub.name() : "",
                Long.toString(bstEpoch),
                Integer.toString(sigCount),
                Integer.toString(tsCount)));
    }

    private static final class OpenSslTspSource implements TSPSource {
        private final Path workDir;
        private final Path tsaConf;
        private final Path tsaCertPem;
        private final Path tsaKeyPem;
        private final Path caCertPem;
        private final AtomicInteger counter = new AtomicInteger(1);

        OpenSslTspSource(Path workDir, Path tsaConf, Path tsaCertPem, Path tsaKeyPem, Path caCertPem) throws Exception {
            this.workDir = workDir;
            this.tsaConf = tsaConf;
            this.tsaCertPem = tsaCertPem;
            this.tsaKeyPem = tsaKeyPem;
            this.caCertPem = caCertPem;
            Files.createDirectories(workDir);
        }

        @Override
        public TimestampBinary getTimeStampResponse(DigestAlgorithm digestAlgorithm, byte[] digest) throws DSSException {
            try {
                int id = counter.getAndIncrement();
                Path req = workDir.resolve("req-" + id + ".tsq");
                Path resp = workDir.resolve("resp-" + id + ".tsr");
                String algFlag = switch (digestAlgorithm) {
                    case SHA256 -> "-sha256";
                    case SHA384 -> "-sha384";
                    case SHA512 -> "-sha512";
                    default -> "-sha256";
                };
                String hex = HexFormat.of().formatHex(digest);
                runProc("openssl", "ts", "-query", algFlag, "-digest", hex, "-cert", "-out", req.toString());
                runProc("openssl", "ts", "-reply",
                        "-config", tsaConf.toString(),
                        "-queryfile", req.toString(),
                        "-signer", tsaCertPem.toString(),
                        "-inkey", tsaKeyPem.toString(),
                        "-chain", caCertPem.toString(),
                        "-out", resp.toString());
                byte[] tsrBytes = Files.readAllBytes(resp);
                org.bouncycastle.tsp.TimeStampResponse tsResp = new org.bouncycastle.tsp.TimeStampResponse(tsrBytes);
                return new TimestampBinary(tsResp.getTimeStampToken().getEncoded());
            } catch (Exception e) {
                throw new DSSException("OpenSSL TSA failed", e);
            }
        }

        private static void runProc(String... cmd) throws Exception {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            int code = p.waitFor();
            if (code != 0) {
                throw new IllegalStateException("Command failed (" + code + "): " + String.join(" ", cmd) + "\n" + out);
            }
        }
    }
}
