use crate::Appearance;
use lopdf::{dictionary, Document, Object, ObjectId, Stream};

pub(super) fn add(document: &mut Document, appearance: &Appearance) -> ObjectId {
    let rectangle = appearance.rectangle;
    let width = rectangle[2] - rectangle[0];
    let height = rectangle[3] - rectangle[1];
    let font = document.add_object(
        dictionary! {"Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica"},
    );
    let text = appearance
        .text
        .replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)");
    let size = (width / (appearance.text.len() as f32 * 0.65))
        .min(height * 0.5)
        .min(12.0);
    let graphics =
        format!("q 0 0 {width} {height} re W n BT /F1 {size} Tf 2 2 Td ({text}) Tj ET Q");
    document.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject", "Subtype" => "Form", "FormType" => 1,
            "BBox" => vec![0.into(), 0.into(), Object::Real(width), Object::Real(height)],
            "Resources" => dictionary! {"Font" => dictionary! {"F1" => font}},
        },
        graphics.into_bytes(),
    ))
}
