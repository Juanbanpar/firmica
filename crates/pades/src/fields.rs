//! PDF AcroForm signature field inspection and creation (`list_signature_fields` /
//! `create_signature_field`) per ISO 32000-1 §12.7.4.5.

use crate::{
    preflight::{
        dictionary_value, has_field_name, load_pdf_document, parse_lock_dict, parse_rect,
        validate_rect_in_page,
    },
    revision::{array_value, build_sig_field_lock_dict, pdf_text_string},
    PadesError, PdfFieldLock, MAX_SIGNATURE_BYTES,
};
use lopdf::{
    dictionary, encryption, encryption::Permissions, Document, IncrementalDocument, Object,
    ObjectId,
};
use secrecy::SecretString;
use std::collections::{BTreeMap, BTreeSet};

/// Summary of an existing `/FT /Sig` AcroForm field in a PDF document.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfSignatureFieldInfo {
    /// Local field name (`/T`).
    pub name: String,
    /// Fully qualified hierarchical field name (`Parent.Child`).
    pub qualified_name: String,
    /// `true` when the field already has a non-null `/V` signature value.
    pub is_signed: bool,
    /// One-based page number hosting the field's widget annotation, when located.
    pub page: Option<u32>,
    /// Widget `/Rect` `[x0, y0, x1, y1]` in page user-space coordinates, when present.
    pub rectangle: Option<[f32; 4]>,
    /// Pre-configured `/Lock` dictionary (`/SigFieldLock`) attached to this field, if any.
    pub field_lock: Option<PdfFieldLock>,
}

/// Specification for adding a new unsigned empty `/FT /Sig` field to a PDF.
#[derive(Clone, Debug, PartialEq)]
pub struct NewSignatureFieldSpec {
    /// Unique local name (`/T`) for the new signature field.
    pub name: String,
    /// One-based page number hosting the widget annotation.
    pub page: u32,
    /// Lower-left / upper-right rectangle `[x0, y0, x1, y1]` within the page `MediaBox`
    /// (`[0, 0, 0, 0]` creates an invisible field).
    pub rectangle: [f32; 4],
    /// Optional ISO 32000 §12.7.4.5 `/Lock` dictionary activated when the field is signed.
    pub field_lock: Option<PdfFieldLock>,
}

/// List all `/FT /Sig` AcroForm signature fields (both signed and unsigned) in a PDF.
pub fn list_signature_fields(pdf: &[u8]) -> Result<Vec<PdfSignatureFieldInfo>, PadesError> {
    list_signature_fields_with_password(pdf, None)
}

/// Password-aware variant of [`list_signature_fields`].
pub fn list_signature_fields_with_password(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Vec<PdfSignatureFieldInfo>, PadesError> {
    let doc = load_pdf_document(pdf, password)?;
    let pages = doc.get_pages();
    let page_by_id: BTreeMap<ObjectId, u32> = pages.iter().map(|(&num, &id)| (id, num)).collect();
    let catalog = doc.catalog()?;
    let Ok(acroform_obj) = catalog.get(b"AcroForm") else {
        return Ok(Vec::new());
    };
    let acroform = doc.dereference(acroform_obj)?.1.as_dict()?;
    let Ok(fields_obj) = acroform.get(b"Fields") else {
        return Ok(Vec::new());
    };
    let fields = doc.dereference(fields_obj)?.1.as_array()?;

    let mut out = Vec::new();
    let mut stack: Vec<(ObjectId, String, Option<Vec<u8>>)> = Vec::new();
    for item in fields.iter().rev() {
        if let Ok(id) = item.as_reference() {
            stack.push((id, String::new(), None));
        }
    }
    let mut visited = BTreeSet::new();
    while let Some((id, prefix, inherited_ft)) = stack.pop() {
        if !visited.insert(id) || visited.len() > 10_000 {
            return Err(PadesError::InvalidPdf);
        }
        let dict = doc.get_dictionary(id)?;
        let local_name = dict
            .get(b"T")
            .ok()
            .and_then(|v| doc.dereference(v).ok())
            .and_then(|(_, v)| lopdf::decode_text_string(v).ok());
        let qualified = match (prefix.is_empty(), &local_name) {
            (true, Some(name)) => name.clone(),
            (false, Some(name)) => format!("{prefix}.{name}"),
            (_, None) => prefix.clone(),
        };
        let ft = dict
            .get(b"FT")
            .and_then(Object::as_name)
            .ok()
            .map(|n| n.to_vec())
            .or(inherited_ft);

        if ft.as_deref() == Some(b"Sig") && local_name.is_some() {
            let is_signed = dict
                .get(b"V")
                .ok()
                .and_then(|v| doc.dereference(v).ok())
                .is_some_and(|(_, v)| !matches!(v, Object::Null));
            let widget_id = locate_widget_id(&doc, id, dict);
            let (page, rectangle) = match widget_id.and_then(|wid| {
                let w = doc.get_dictionary(wid).ok()?;
                let pid = w
                    .get(b"P")
                    .and_then(Object::as_reference)
                    .ok()
                    .filter(|p| page_by_id.contains_key(p))
                    .or_else(|| find_widget_page(&doc, &pages, wid));
                let pnum = pid.and_then(|p| page_by_id.get(&p).copied());
                let rect = parse_rect(&doc, w);
                Some((pnum, rect))
            }) {
                Some(pair) => pair,
                None => (None, parse_rect(&doc, dict)),
            };
            let field_lock = dict
                .get(b"Lock")
                .ok()
                .and_then(|lock_obj| parse_lock_dict(&doc, lock_obj));
            out.push(PdfSignatureFieldInfo {
                name: local_name.unwrap_or_default(),
                qualified_name: qualified.clone(),
                is_signed,
                page,
                rectangle,
                field_lock,
            });
        }

        if let Ok(kids_obj) = dict.get(b"Kids") {
            if let Ok(kids) = doc.dereference(kids_obj)?.1.as_array() {
                for kid in kids.iter().rev() {
                    if let Ok(kid_id) = kid.as_reference() {
                        stack.push((kid_id, qualified.clone(), ft.clone()));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Add a new unsigned empty `/FT /Sig` AcroForm signature field in an incremental PDF update.
pub fn create_signature_field(
    pdf: &[u8],
    spec: &NewSignatureFieldSpec,
) -> Result<Vec<u8>, PadesError> {
    create_signature_field_with_password(pdf, spec, None)
}

/// Password-aware variant of [`create_signature_field`].
pub fn create_signature_field_with_password(
    pdf: &[u8],
    spec: &NewSignatureFieldSpec,
    password: Option<&SecretString>,
) -> Result<Vec<u8>, PadesError> {
    if !firmica_signing::format::is_valid_pdf_metadata(&spec.name) {
        return Err(PadesError::InvalidAppearance);
    }
    let mut doc = load_pdf_document(pdf, password)?;
    if let Some(state) = doc.encryption_state.as_ref() {
        let is_owner = password
            .is_some_and(|pw| crate::preflight::is_owner_password_authenticated(&doc, state, pw));
        if state.encrypt_object_id().is_none()
            || (!is_owner && !state.permissions().contains(Permissions::FILLABLE))
        {
            return Err(PadesError::UnsupportedPdf);
        }
    }
    let catalog = doc.catalog()?;
    if dictionary_value(&doc, catalog, b"AcroForm")?.has(b"XFA") {
        return Err(PadesError::UnsupportedPdf);
    }
    if has_field_name(&doc, &spec.name)? {
        return Err(PadesError::InvalidAppearance);
    }
    let pages = doc.get_pages();
    let page_id = *pages.get(&spec.page).ok_or(PadesError::InvalidAppearance)?;
    if spec.rectangle != [0.0, 0.0, 0.0, 0.0] {
        validate_rect_in_page(&doc, page_id, spec.rectangle)?;
    }

    let root = doc.trailer.get(b"Root")?.as_reference()?;
    let mut catalog = doc.catalog()?.clone();
    let mut acroform = dictionary_value(&doc, &catalog, b"AcroForm")?;
    let mut fields = array_value(&doc, &acroform, b"Fields")?;
    let mut page_dict = doc.get_dictionary(page_id)?.clone();
    let mut annotations = array_value(&doc, &page_dict, b"Annots")?;

    let encryption_state = doc.encryption_state.take();
    let mut update = IncrementalDocument::create_from(pdf.to_vec(), doc);

    let mut widget = dictionary! {
        "Type" => "Annot",
        "Subtype" => "Widget",
        "FT" => "Sig",
        "T" => pdf_text_string(&spec.name),
        "P" => page_id,
        "Rect" => spec
            .rectangle
            .into_iter()
            .map(|v| Object::Real(f64::from(v)))
            .collect::<Vec<_>>(),
        "F" => 4_i64,
    };
    if let Some(lock) = &spec.field_lock {
        let lock_dict = build_sig_field_lock_dict(lock)?;
        let lock_id = update.new_document.add_object(lock_dict);
        widget.set("Lock", lock_id);
    }
    let widget_id = update.new_document.add_object(widget);
    fields.push(widget_id.into());
    annotations.push(widget_id.into());

    acroform.set("Fields", fields);
    catalog.set("AcroForm", update.new_document.add_object(acroform));
    update.new_document.set_object(root, catalog);
    page_dict.set("Annots", annotations);
    update.new_document.set_object(page_id, page_dict);

    if let Some(state) = encryption_state {
        let encrypt_id = state
            .encrypt_object_id()
            .ok_or(PadesError::UnsupportedPdf)?;
        for (&obj_id, obj) in &mut update.new_document.objects {
            encryption::encrypt_object(&state, obj_id, obj).map_err(|_| PadesError::Encoding)?;
        }
        update
            .new_document
            .trailer
            .set(b"Encrypt", Object::Reference(encrypt_id));
    }

    let mut output = Vec::new();
    update
        .save_to(&mut output)
        .map_err(|_| PadesError::Encoding)?;
    if output.len() > MAX_SIGNATURE_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    Ok(output)
}

fn locate_widget_id(doc: &Document, id: ObjectId, dict: &lopdf::Dictionary) -> Option<ObjectId> {
    if dict.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Widget") {
        return Some(id);
    }
    let kids = doc
        .dereference(dict.get(b"Kids").ok()?)
        .ok()?
        .1
        .as_array()
        .ok()?;
    for kid in kids {
        if let Ok(kid_id) = kid.as_reference() {
            if let Ok(kid_dict) = doc.get_dictionary(kid_id) {
                if kid_dict.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Widget") {
                    return Some(kid_id);
                }
            }
        }
    }
    None
}

fn find_widget_page(
    doc: &Document,
    pages: &BTreeMap<u32, ObjectId>,
    widget_id: ObjectId,
) -> Option<ObjectId> {
    for &page_id in pages.values() {
        let Ok(page) = doc.get_dictionary(page_id) else {
            continue;
        };
        let Ok(annots_obj) = page.get(b"Annots") else {
            continue;
        };
        let Ok((_, Object::Array(annots))) = doc.dereference(annots_obj) else {
            continue;
        };
        if annots
            .iter()
            .any(|a| a.as_reference().ok() == Some(widget_id))
        {
            return Some(page_id);
        }
    }
    None
}
