package firmica.interop;

import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.EvidenceRecordWrapper;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.TimestampWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDigestMatcher;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.evidencerecord.common.validation.DefaultEvidenceRecordValidator;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.validationreport.ValidationReportFacade;
import eu.europa.esig.validationreport.jaxb.SignatureValidationReportType;
import eu.europa.esig.validationreport.jaxb.ValidationReportType;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Offline cross-validation harness using official EU eSignature DSS 6.5.2.
 *
 * Runs strictly offline against disposable synthetic keys, certificates, CRLs,
 * OCSP responses, and RFC 3161 timestamps produced by Firmica tests. Never makes network calls.
 */
public final class DssInteropValidator {
    private DssInteropValidator() {}

    public static void main(String[] args) throws Exception {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            BouncyCastleProvider bc = new BouncyCastleProvider();
            // EU DSS DigestAlgorithm.SHAKE256 (RFC 8419 id-shake256) requests JCA name "SHAKE-256",
            // whereas BouncyCastle registers the 512-bit SHAKE256 MessageDigest as "SHAKE256-512".
            bc.put("Alg.Alias.MessageDigest.SHAKE-256", "SHAKE256-512");
            Security.addProvider(bc);
        }
        if (args.length < 2 || args.length > 3) {
            System.err.println("Usage: DssInteropValidator <ca-cert.der> <manifest.tsv> [policy.xml]");
            System.exit(2);
        }

        CertificateToken caCert = DSSUtils.loadCertificate(Files.readAllBytes(Path.of(args[0])));
        CommonTrustedCertificateSource trustedSource = new CommonTrustedCertificateSource();
        trustedSource.addCertificate(caCert);

        CommonCertificateVerifier verifier = new CommonCertificateVerifier(true);
        verifier.setTrustedCertSources(trustedSource);
        verifier.setOcspSource(null);
        verifier.setCrlSource(null);
        verifier.setAIASource(null);

        Path policyPath = args.length == 3 ? Path.of(args[2]) : null;
        List<String> lines = Files.readAllLines(Path.of(args[1]), StandardCharsets.UTF_8);
        int failures = 0;
        int passed = 0;

        for (String line : lines) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split("\t", -1);
            if (parts.length < 6 || parts.length > 9) {
                throw new IllegalArgumentException("Malformed manifest line: " + line);
            }
            String label = parts[0];
            String expectedFormat = parts[1];
            int minTimestamps = Integer.parseInt(parts[2]);
            boolean requireAtsHashIndex = Boolean.parseBoolean(parts[3]);
            Path signedPath = Path.of(parts[4]);
            String detachedPath = parts[5];
            String expectedIndication = parts.length >= 7 ? parts[6] : "";
            String etsiReportXmlPath = parts.length >= 8 ? parts[7] : "";
            int minSignatures = parts.length >= 9 && !parts[8].isEmpty()
                    ? Integer.parseInt(parts[8])
                    : 1;

            try {
                if (expectedFormat.equals("ASN1_EVIDENCE_RECORD")
                        || expectedFormat.equals("XML_EVIDENCE_RECORD")) {
                    validateEvidenceRecord(
                            verifier,
                            label,
                            expectedFormat,
                            minTimestamps,
                            signedPath,
                            detachedPath);
                } else if (expectedFormat.equals("ASIC_TIMESTAMP_CONTAINER")) {
                    validateAsicTimestampContainer(verifier, label, minTimestamps, signedPath);
                } else if (expectedFormat.equals("ASIC_ER_CONTAINER")) {
                    validateAsicErContainer(verifier, label, minTimestamps, signedPath);
                } else {
                    validateOne(
                            verifier,
                            policyPath,
                            label,
                            expectedFormat,
                            minSignatures,
                            minTimestamps,
                            requireAtsHashIndex,
                            signedPath,
                            detachedPath,
                            expectedIndication,
                            etsiReportXmlPath);
                }
                passed++;
            } catch (Throwable t) {
                failures++;
                System.err.println("FAIL [" + label + "]: " + t.getMessage());
                t.printStackTrace(System.err);
            }
        }

        System.out.println("EU DSS 6.5.2 interop summary: " + passed + " passed, " + failures + " failed");
        if (failures > 0 || passed == 0) {
            System.exit(1);
        }
    }

    private static void validateAsicTimestampContainer(
            CommonCertificateVerifier verifier,
            String label,
            int minTimestamps,
            Path containerPath) {
        DSSDocument doc = new FileDocument(containerPath.toFile());
        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(doc);
        validator.setCertificateVerifier(verifier);
        Reports reports = validator.validateDocument();
        DiagnosticData diag = reports.getDiagnosticData();
        List<TimestampWrapper> timestamps = diag.getTimestampList();
        if (timestamps.size() < minTimestamps) {
            throw new AssertionError("Expected at least " + minTimestamps + " container timestamp(s), found " + timestamps.size());
        }
        for (TimestampWrapper ts : timestamps) {
            if (!ts.isMessageImprintDataFound() || !ts.isMessageImprintDataIntact()) {
                throw new AssertionError("ASiC standalone timestamp imprint invalid");
            }
            if (!ts.isSignatureIntact() || !ts.isSignatureValid()) {
                throw new AssertionError("ASiC standalone timestamp signature invalid");
            }
        }
        System.out.println("PASS [" + label + "] type=ASIC_TIMESTAMP_CONTAINER timestamps=" + timestamps.size());
    }

    private static void validateAsicErContainer(
            CommonCertificateVerifier verifier,
            String label,
            int minTimestamps,
            Path containerPath) {
        DSSDocument doc = new FileDocument(containerPath.toFile());
        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(doc);
        validator.setCertificateVerifier(verifier);
        Reports reports = validator.validateDocument();
        DiagnosticData diag = reports.getDiagnosticData();
        List<EvidenceRecordWrapper> ers = diag.getEvidenceRecords();
        if (ers.isEmpty()) {
            throw new AssertionError("Expected standalone Evidence Record in ASiC container, found none");
        }
        for (EvidenceRecordWrapper er : ers) {
            if (!er.isStructuralValidationValid()) {
                throw new AssertionError("ASiC ER structural validation failed: " + er.getStructuralValidationMessages());
            }
            for (XmlDigestMatcher m : er.getDigestMatchers()) {
                if (!m.isDataFound() || !m.isDataIntact()) {
                    throw new AssertionError("ASiC ER digest matcher failed: " + m.getDocumentName());
                }
            }
            if (er.getTimestampList().size() < minTimestamps) {
                throw new AssertionError("ASiC ER had fewer timestamps than expected");
            }
            for (TimestampWrapper ts : er.getTimestampList()) {
                if (!ts.isMessageImprintDataFound() || !ts.isMessageImprintDataIntact()
                        || !ts.isSignatureIntact() || !ts.isSignatureValid()) {
                    throw new AssertionError("ASiC ER timestamp invalid");
                }
            }
        }
        System.out.println("PASS [" + label + "] type=ASIC_ER_CONTAINER ers=" + ers.size());
    }

    private static void validateOne(
            CommonCertificateVerifier verifier,
            Path policyPath,
            String label,
            String expectedFormat,
            int minSignatures,
            int minTimestamps,
            boolean requireAtsHashIndex,
            Path signedPath,
            String detachedPath,
            String expectedIndication,
            String etsiReportXmlPath) throws Exception {
        DSSDocument signedDoc = new FileDocument(signedPath.toFile());
        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(signedDoc);
        validator.setCertificateVerifier(verifier);
        if (!detachedPath.isEmpty()) {
            List<DSSDocument> detachedDocs = new ArrayList<>();
            for (String p : detachedPath.split(";")) {
                if (!p.isEmpty()) {
                    detachedDocs.add(new FileDocument(Path.of(p).toFile()));
                }
            }
            validator.setDetachedContents(detachedDocs);
        }

        Reports reports = policyPath != null
                ? validator.validateDocument(policyPath.toFile())
                : validator.validateDocument();
        DiagnosticData diag = reports.getDiagnosticData();
        List<SignatureWrapper> sigs = diag.getSignatures();
        if (sigs.size() < minSignatures) {
            throw new AssertionError(
                    "Expected at least " + minSignatures + " signature(s), EU DSS found " + sigs.size());
        }

        for (SignatureWrapper sig : sigs) {
            String detectedFormat = sig.getSignatureFormat() != null
                    ? sig.getSignatureFormat().name()
                    : "NULL";
            if (!expectedFormat.equals("*") && !detectedFormat.equals(expectedFormat)) {
                throw new AssertionError(
                        "Expected signature format " + expectedFormat + " but EU DSS detected " + detectedFormat);
            }
            if (!sig.isSignatureIntact()) {
                throw new AssertionError("EU DSS reports signature cryptographic value NOT intact");
            }
            if (!sig.isSignatureValid()) {
                throw new AssertionError(
                        "EU DSS reports signature NOT valid (digest/reference mismatch): "
                                + sig.getDigestMatchers());
            }
        }

        List<TimestampWrapper> timestamps = diag.getTimestampList();
        if (timestamps.size() < minTimestamps) {
            throw new AssertionError(
                    "Expected at least " + minTimestamps + " timestamp(s), EU DSS found " + timestamps.size());
        }

        boolean foundValidAtsHashIndex = false;
        for (TimestampWrapper ts : timestamps) {
            if (!ts.isMessageImprintDataFound() || !ts.isMessageImprintDataIntact()) {
                throw new AssertionError(
                        "EU DSS timestamp [" + ts.getType() + "] imprint invalid: found="
                                + ts.isMessageImprintDataFound()
                                + " intact="
                                + ts.isMessageImprintDataIntact());
            }
            if (!ts.isSignatureIntact() || !ts.isSignatureValid()) {
                throw new AssertionError(
                        "EU DSS timestamp [" + ts.getType() + "] signature invalid: intact="
                                + ts.isSignatureIntact()
                                + " valid="
                                + ts.isSignatureValid());
            }
            if (ts.getType() == TimestampType.ARCHIVE_TIMESTAMP && ts.isAtsHashIndexValid()) {
                foundValidAtsHashIndex = true;
            }
        }

        if (requireAtsHashIndex && !foundValidAtsHashIndex) {
            throw new AssertionError(
                    "Expected valid CAdES ATSHashIndexV3 archive timestamp, but none passed isAtsHashIndexValid()");
        }

        int embeddedErCount = 0;
        if (label.startsWith("embedded-ers-")
                || (label.contains("-embedded-ers") && !label.startsWith("jades-"))) {
            List<EvidenceRecordWrapper> embeddedErs = diag.getEvidenceRecords();
            if (embeddedErs.isEmpty()) {
                throw new AssertionError("Expected embedded Evidence Record in " + label + " but EU DSS found none");
            }
            embeddedErCount = embeddedErs.size();
            for (EvidenceRecordWrapper er : embeddedErs) {
                if (!er.isStructuralValidationValid()) {
                    throw new AssertionError(
                            "Embedded ERS structural validation failed: " + er.getStructuralValidationMessages());
                }
                List<XmlDigestMatcher> matchers = er.getDigestMatchers();
                if (matchers.isEmpty()) {
                    throw new AssertionError("Embedded ERS had no DigestMatchers");
                }
                for (XmlDigestMatcher m : matchers) {
                    if (!m.isDataFound() || !m.isDataIntact()) {
                        throw new AssertionError(
                                "Embedded ERS digest matcher failed: type=" + m.getType()
                                        + " doc=" + m.getDocumentName()
                                        + " found=" + m.isDataFound()
                                        + " intact=" + m.isDataIntact());
                    }
                }
                List<TimestampWrapper> erTsts = er.getTimestampList();
                if (erTsts.isEmpty()) {
                    throw new AssertionError("Embedded ERS had no timestamps");
                }
                for (TimestampWrapper ts : erTsts) {
                    if (!ts.isMessageImprintDataFound() || !ts.isMessageImprintDataIntact()) {
                        throw new AssertionError("Embedded ERS timestamp imprint invalid");
                    }
                    if (!ts.isSignatureIntact() || !ts.isSignatureValid()) {
                        throw new AssertionError("Embedded ERS timestamp signature invalid");
                    }
                }
            }
        }

        SimpleReport simple = reports.getSimpleReport();
        String sigId = simple.getFirstSignatureId();
        Indication ind = simple.getIndication(sigId);
        SubIndication sub = simple.getSubIndication(sigId);
        String actualInd = ind != null ? ind.name() : "NULL";
        String actualCombined = sub != null ? actualInd + "/" + sub.name() : actualInd;

        if (!expectedIndication.isEmpty() && !actualCombined.equals(expectedIndication)) {
            List<String> errTexts = simple.getAdESValidationErrors(sigId).stream()
                    .map(m -> m.getKey() + ": " + m.getValue())
                    .toList();
            throw new AssertionError(
                    "Expected EU DSS SimpleReport indication " + expectedIndication
                            + " but got " + actualCombined
                            + " (errors=" + errTexts + ")");
        }

        if (!etsiReportXmlPath.isEmpty()) {
            String xmlContent = Files.readString(Path.of(etsiReportXmlPath), StandardCharsets.UTF_8);
            ValidationReportType vr = ValidationReportFacade.newFacade().unmarshall(xmlContent, true);
            List<SignatureValidationReportType> vrSigs = vr.getSignatureValidationReport();
            if (vrSigs == null || vrSigs.isEmpty()) {
                throw new AssertionError("Firmica ETSI TS 119 102-2 XML report contained no SignatureValidationReport");
            }
            Indication vrInd = vrSigs.get(0).getSignatureValidationStatus().getMainIndication();
            if (vrInd != ind) {
                throw new AssertionError(
                        "Firmica ETSI TS 119 102-2 XML MainIndication " + vrInd
                                + " disagrees with EU DSS SimpleReport " + ind);
            }
        }

        System.out.println(
                "PASS [" + label + "] format=" + sigs.get(0).getSignatureFormat().name()
                        + " sigs=" + sigs.size()
                        + " timestamps=" + timestamps.size()
                        + " dss=" + actualCombined
                        + (embeddedErCount > 0 ? " embeddedErs=" + embeddedErCount + "(VALID)" : "")
                        + (!etsiReportXmlPath.isEmpty() ? " etsiReportXsd=VALID" : "")
                        + (requireAtsHashIndex ? " atsHashIndexV3=VALID" : ""));
    }

    private static void validateEvidenceRecord(
            CommonCertificateVerifier verifier,
            String label,
            String expectedType,
            int minTimestamps,
            Path erPath,
            String detachedPaths) {
        DSSDocument erDoc = new FileDocument(erPath.toFile());
        DefaultEvidenceRecordValidator validator = DefaultEvidenceRecordValidator.fromDocument(erDoc);
        validator.setCertificateVerifier(verifier);
        if (!detachedPaths.isEmpty()) {
            List<DSSDocument> docs = new ArrayList<>();
            for (String p : detachedPaths.split(";")) {
                if (!p.isEmpty()) {
                    docs.add(new FileDocument(Path.of(p).toFile()));
                }
            }
            validator.setDetachedContents(docs);
        }

        Reports reports = validator.validateDocument();
        DiagnosticData diag = reports.getDiagnosticData();
        List<EvidenceRecordWrapper> ers = diag.getEvidenceRecords();
        if (ers.isEmpty()) {
            throw new AssertionError("No evidence records detected by EU DSS");
        }
        EvidenceRecordWrapper er = ers.get(0);
        String actualType = er.getEvidenceRecordType() != null
                ? er.getEvidenceRecordType().name()
                : "NULL";
        if (!actualType.equals(expectedType)) {
            throw new AssertionError(
                    "Expected evidence record type " + expectedType + " but EU DSS detected " + actualType);
        }
        if (!er.isStructuralValidationValid()) {
            throw new AssertionError(
                    "EU DSS evidence record structural validation failed: "
                            + er.getStructuralValidationMessages());
        }
        List<XmlDigestMatcher> matchers = er.getDigestMatchers();
        if (matchers.isEmpty()) {
            throw new AssertionError("EU DSS found no DigestMatchers for evidence record");
        }
        for (XmlDigestMatcher m : matchers) {
            if (!m.isDataFound() || !m.isDataIntact()) {
                throw new AssertionError(
                        "EU DSS evidence record digest matcher failed: type=" + m.getType()
                                + " doc=" + m.getDocumentName()
                                + " found=" + m.isDataFound()
                                + " intact=" + m.isDataIntact());
            }
        }
        List<TimestampWrapper> timestamps = er.getTimestampList();
        if (timestamps.size() < minTimestamps) {
            throw new AssertionError(
                    "Expected at least " + minTimestamps + " ERS timestamp(s), EU DSS found "
                            + timestamps.size());
        }
        for (TimestampWrapper ts : timestamps) {
            if (!ts.isMessageImprintDataFound() || !ts.isMessageImprintDataIntact()) {
                throw new AssertionError(
                        "EU DSS ERS timestamp [" + ts.getId() + "] imprint invalid: found="
                                + ts.isMessageImprintDataFound()
                                + " intact="
                                + ts.isMessageImprintDataIntact());
            }
            if (!ts.isSignatureIntact() || !ts.isSignatureValid()) {
                throw new AssertionError(
                        "EU DSS ERS timestamp [" + ts.getId() + "] signature invalid: intact="
                                + ts.isSignatureIntact()
                                + " valid="
                                + ts.isSignatureValid());
            }
        }

        System.out.println(
                "PASS [" + label + "] type=" + actualType
                        + " structural=VALID"
                        + " matchers=" + matchers.size()
                        + " timestamps=" + timestamps.size());
    }
}
