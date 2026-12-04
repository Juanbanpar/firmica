use crate::{
    appearance,
    byte_range::embed,
    preflight::{dictionary_value, inspect_objects, parse},
    PadesError, PdfOptions, MAX_SIGNATURE_BYTES,
};
use firmica_signing::{SignatureAlgorithm, SigningKey};
use lopdf::{
    dictionary, Dictionary, Document, IncrementalDocument, Object, ObjectId, StringFormat,
};
use std::{collections::BTreeMap, time::SystemTime};

/// Append one approval signature; invokes the provider once after PDF preflight.
///
/// Hashes the complete final revision except the hexadecimal `/Contents` value,
/// including its delimiters. Fixed-width ByteRange replacement preserves offsets.
/// No earlier revision is reserialized. Adds a fresh field; does not fill an
/// existing signature field or modify a certified/locked document.
///
/// `signing_time` is a caller claim, not trusted time. Provider verification and
/// certificate restrictions/consent are caller responsibilities. Errors return
/// no partial output. Close the provider successfully before publishing bytes.
pub fn sign(
    key: &mut dyn SigningKey,
    pdf: &[u8],
    algorithm: SignatureAlgorithm,
    options: &PdfOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, PadesError> {
    let doc = parse(pdf, options)?;
    let identity = key.identity();
    if !identity.within_limits() {
        return Err(PadesError::InputTooLarge);
    }
    // Leave room for ASN.1, signed attributes and the provider's 64-KiB signature cap.
    let reserve = std::iter::once(&identity.certificate_der)
        .chain(&identity.additional_certificates)
        .map(Vec::len)
        .sum::<usize>()
        + 128 * 1024;
    let time =
        der::DateTime::from_system_time(signing_time).map_err(|_| PadesError::InvalidTime)?;
    let date = format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}Z",
        time.year(),
        time.month(),
        time.day(),
        time.hour(),
        time.minutes(),
        time.seconds()
    );
    let root = doc.trailer.get(b"Root")?.as_reference()?;
    let mut catalog = doc.catalog()?.clone();
    let mut acroform = dictionary_value(&doc, &catalog, b"AcroForm")?;
    if acroform.has(b"XFA") {
        return Err(PadesError::UnsupportedPdf);
    }
    let mut fields = array_value(&doc, &acroform, b"Fields")?;
    let page_map = doc.get_pages();
    let primary_page = options
        .appearance
        .as_ref()
        .and_then(|a| a.primary_page())
        .unwrap_or(1);
    let primary_page_id = *page_map.get(&primary_page).ok_or(PadesError::InvalidPdf)?;
    let mut touched_pages: BTreeMap<ObjectId, (Dictionary, Vec<Object>)> = BTreeMap::new();
    let mut register_page = |page_id: ObjectId| -> Result<(), PadesError> {
        if let std::collections::btree_map::Entry::Vacant(slot) = touched_pages.entry(page_id) {
            let page = doc.get_dictionary(page_id)?.clone();
            let annotations = array_value(&doc, &page, b"Annots")?;
            slot.insert((page, annotations));
        }
        Ok(())
    };
    register_page(primary_page_id)?;
    if let Some(appearance) = &options.appearance {
        for placement in &appearance.placements {
            let page_id = *page_map
                .get(&placement.page)
                .ok_or(PadesError::InvalidAppearance)?;
            register_page(page_id)?;
        }
    }
    let mut update = IncrementalDocument::create_from(pdf.to_vec(), doc);
    let new = &mut update.new_document;
    let sig = new.add_object(dictionary! {
        "Type" => "Sig", "Filter" => "Adobe.PPKLite", "SubFilter" => "ETSI.CAdES.detached",
        "M" => Object::string_literal(date),
        "ByteRange" => vec![0_i64.into(), 9_999_999_999_i64.into(), 9_999_999_999_i64.into(), 9_999_999_999_i64.into()],
        "Contents" => Object::String(vec![0; reserve], StringFormat::Hexadecimal),
    });
    let primary_rectangle = options
        .appearance
        .as_ref()
        .and_then(|a| a.placements.first())
        .map_or([0.0; 4], |p| p.rectangle);
    // Object numbers are unique across all revisions; the name avoids earlier field names.
    let field_name = format!("FirmicaSignature{}", sig.0);
    inspect_objects(update.get_prev_documents(), Some(&field_name))?;
    let new = &mut update.new_document;
    let mut widget = dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "FT" => "Sig", "F" => 132,
        "T" => Object::string_literal(field_name), "V" => sig, "P" => primary_page_id,
        "Rect" => primary_rectangle.into_iter().map(Object::Real).collect::<Vec<_>>(),
    };
    if let Some(appearance) = &options.appearance {
        if let Some(first) = appearance.placements.first() {
            let stream = appearance::add(
                new,
                first.rectangle,
                &appearance.text,
                &appearance.drawing,
                appearance.style,
            );
            widget.set("AP", dictionary! {"N" => stream});
        }
    }
    let widget_id = new.add_object(widget);
    fields.push(widget_id.into());
    if let Some((_, annotations)) = touched_pages.get_mut(&primary_page_id) {
        annotations.push(widget_id.into());
    }
    if let Some(appearance) = &options.appearance {
        for placement in appearance.placements.iter().skip(1) {
            let page_id = *page_map
                .get(&placement.page)
                .ok_or(PadesError::InvalidAppearance)?;
            let stream = appearance::add(
                new,
                placement.rectangle,
                &appearance.text,
                &appearance.drawing,
                appearance.style,
            );
            let stamp_id = new.add_object(dictionary! {
                "Type" => "Annot",
                "Subtype" => "Stamp",
                "Rect" => placement.rectangle.into_iter().map(Object::Real).collect::<Vec<_>>(),
                "F" => 4,
                "AP" => dictionary! { "N" => stream },
            });
            if let Some((_, annotations)) = touched_pages.get_mut(&page_id) {
                annotations.push(stamp_id.into());
            }
        }
    }
    let flags = acroform
        .get(b"SigFlags")
        .and_then(Object::as_i64)
        .unwrap_or(0)
        | 3;
    acroform.set("SigFlags", flags);
    acroform.set("Fields", fields);
    catalog.set("AcroForm", new.add_object(acroform));
    // PDF 1.7 defines the ETSI subfilter through the Adobe extension dictionary.
    if update.get_prev_documents().version != "2.0"
        && catalog.get(b"Version").and_then(Object::as_name).ok() != Some(b"2.0")
    {
        catalog.set("Version", Object::Name(b"1.7".to_vec()));
    }
    let extensions = catalog.get(b"Extensions").ok().cloned();
    let mut extensions = if let Some(value) = extensions {
        update
            .get_prev_documents()
            .dereference(&value)?
            .1
            .as_dict()?
            .clone()
    } else {
        Dictionary::new()
    };
    if dictionary_value(update.get_prev_documents(), &extensions, b"ESIC")?
        .get(b"ExtensionLevel")
        .and_then(Object::as_i64)
        .unwrap_or(0)
        < 2
    {
        extensions.set(
            "ESIC",
            dictionary! {"BaseVersion" => "1.7", "ExtensionLevel" => 2},
        );
    }
    catalog.set("Extensions", extensions);
    update.new_document.set_object(root, catalog);
    for (page_id, (mut page, annotations)) in touched_pages {
        page.set("Annots", annotations);
        update.new_document.set_object(page_id, page);
    }
    let mut output = Vec::new();
    update
        .save_to(&mut output)
        .map_err(|_| PadesError::Encoding)?;
    if output.len() > MAX_SIGNATURE_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    embed(key, algorithm, output, pdf.len(), sig.0, reserve)
}

pub(super) fn array_value(
    doc: &Document,
    dict: &Dictionary,
    key: &[u8],
) -> Result<Vec<Object>, PadesError> {
    if !dict.has(key) {
        return Ok(Vec::new());
    }
    Ok(doc.dereference(dict.get(key)?)?.1.as_array()?.clone())
}
