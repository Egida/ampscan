//! PDF low-level document writer and layout primitives
use super::text::sanitize;
use anyhow::{Context, Result};
use printpdf::{
    BuiltinFont, Line, LinePoint, Mm, Op, PdfDocument, PdfFontHandle, PdfPage, PdfSaveOptions,
    Point, Pt, TextItem,
};

// ═══════════════════════════════════════════════════════════════════════════
// Constants — A4 page layout
// ═══════════════════════════════════════════════════════════════════════════

pub const PAGE_W: f32 = 210.0;
pub const PAGE_H: f32 = 297.0;
pub const MARGIN: f32 = 20.0;

// Font sizes (points)
pub const TITLE_SIZE: f32 = 28.0;
pub const HEADING_SIZE: f32 = 16.0;
pub const SUBHEADING_SIZE: f32 = 12.0;
pub const BODY_SIZE: f32 = 10.0;
pub const SMALL_SIZE: f32 = 8.0;

// Line heights (mm) — approximate for each font size
pub const TITLE_LH: f32 = 12.0;
pub const HEADING_LH: f32 = 7.0;
pub const SUBHEADING_LH: f32 = 5.5;
pub const BODY_LH: f32 = 4.5;
pub const SMALL_LH: f32 = 3.5;

// ═══════════════════════════════════════════════════════════════════════════
// PDF Writer helper
// ═══════════════════════════════════════════════════════════════════════════

pub struct PdfWriter {
    pub doc: PdfDocument,
    pub page_index: usize,
    /// Current Y position from the BOTTOM of the page (decreases as we add content)
    pub y: f32,
}

impl PdfWriter {
    pub fn new() -> Result<Self> {
        let mut doc = PdfDocument::new("AmpScan - DDoS Amplification Report");
        doc.pages.push(PdfPage::new(Mm(PAGE_W), Mm(PAGE_H), vec![]));

        Ok(Self {
            doc,
            page_index: 0,
            y: PAGE_H - MARGIN,
        })
    }

    /// Create a new page and reset Y to the top.
    pub fn new_page(&mut self) {
        self.doc
            .pages
            .push(PdfPage::new(Mm(PAGE_W), Mm(PAGE_H), vec![]));
        self.page_index = self.doc.pages.len() - 1;
        self.y = PAGE_H - MARGIN;
    }

    /// Ensure there's enough space; if not, start a new page.
    pub fn ensure_space(&mut self, needed_mm: f32) {
        if self.y - needed_mm < MARGIN {
            self.new_page();
        }
    }

    /// Write text at the current Y position, left-aligned at MARGIN.
    pub fn text(&mut self, text: &str, size: f32, line_h: f32, bold: bool) {
        self.ensure_space(line_h);
        let font = if bold {
            PdfFontHandle::Builtin(BuiltinFont::HelveticaBold)
        } else {
            PdfFontHandle::Builtin(BuiltinFont::Helvetica)
        };
        let page = &mut self.doc.pages[self.page_index];
        page.ops.push(Op::StartTextSection);
        page.ops.push(Op::SetTextCursor {
            pos: Point::new(Mm(MARGIN), Mm(self.y)),
        });
        page.ops.push(Op::SetFont {
            font,
            size: Pt(size),
        });
        page.ops.push(Op::ShowText {
            items: vec![TextItem::Text(sanitize(text))],
        });
        page.ops.push(Op::EndTextSection);
        self.y -= line_h;
    }

    /// Write text at a specific X position (relative to page left), at current Y.
    pub fn text_at(&mut self, text: &str, size: f32, x: f32, bold: bool) {
        let font = if bold {
            PdfFontHandle::Builtin(BuiltinFont::HelveticaBold)
        } else {
            PdfFontHandle::Builtin(BuiltinFont::Helvetica)
        };
        let page = &mut self.doc.pages[self.page_index];
        page.ops.push(Op::StartTextSection);
        page.ops.push(Op::SetTextCursor {
            pos: Point::new(Mm(x), Mm(self.y)),
        });
        page.ops.push(Op::SetFont {
            font,
            size: Pt(size),
        });
        page.ops.push(Op::ShowText {
            items: vec![TextItem::Text(sanitize(text))],
        });
        page.ops.push(Op::EndTextSection);
    }

    /// Skip vertical space.
    pub fn skip(&mut self, mm: f32) {
        self.y -= mm;
    }

    /// Draw a horizontal line at the current Y position.
    pub fn hline(&mut self) {
        let page = &mut self.doc.pages[self.page_index];
        let line = Line {
            points: vec![
                LinePoint {
                    p: Point::new(Mm(MARGIN), Mm(self.y)),
                    bezier: false,
                },
                LinePoint {
                    p: Point::new(Mm(PAGE_W - MARGIN), Mm(self.y)),
                    bezier: false,
                },
            ],
            is_closed: false,
        };
        page.ops.push(Op::DrawLine { line });
        self.skip(5.0);
    }

    /// Save the document to a file securely (`O_NOFOLLOW` + `0600` on Unix).
    pub fn save(self, path: &str) -> Result<()> {
        let mut warnings = Vec::new();
        let bytes = self.doc.save(&PdfSaveOptions::default(), &mut warnings);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("Failed to create PDF file: {}", path))?;
            file.write_all(&bytes)
                .with_context(|| format!("Failed to write PDF file: {}", path))?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("Failed to set 0600 permissions on PDF file: {}", path))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, bytes)
                .with_context(|| format!("Failed to create PDF file: {}", path))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn test_pdf_writer_save_sets_0600_and_rejects_symlink() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = std::env::temp_dir().join(format!("ampscan_pdf_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let out = dir.join("report.pdf");
        let writer = PdfWriter::new().unwrap();
        writer.save(out.to_str().unwrap()).unwrap();
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let link = dir.join("evil_link.pdf");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"keep-me").unwrap();
        symlink(&victim, &link).unwrap();

        let writer2 = PdfWriter::new().unwrap();
        assert!(writer2.save(link.to_str().unwrap()).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep-me");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
