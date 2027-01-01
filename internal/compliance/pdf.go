package compliance

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
)

const (
	a4WidthPt  = 595.28
	a4HeightPt = 841.89
	pdfMarginX = 48.0
	pdfTopY    = 792.0
	pdfMinY    = 56.0
)

type pdfDoc struct {
	title     string
	watermark string
	pages     []*bytes.Buffer
	cur       *bytes.Buffer
	y         float64
}

func newPDFDoc(title, watermark string) *pdfDoc {
	d := &pdfDoc{
		title:     title,
		watermark: watermark,
	}
	d.addPage()
	return d
}

func (d *pdfDoc) addPage() {
	var buf bytes.Buffer
	d.pages = append(d.pages, &buf)
	d.cur = &buf
	d.y = pdfTopY
	if d.watermark != "" {
		// Clean top draft banner so both visual readers and pdftotext read it clearly without scattered rotated glyphs.
		fmt.Fprintf(&buf, "q\n0.98 0.92 0.92 rg\n%.2f %.2f %.2f 22 re f\n0.75 0.18 0.18 RG\n0.8 w\n%.2f %.2f %.2f 22 re S\nQ\n",
			pdfMarginX, d.y-16, a4WidthPt-2*pdfMarginX, pdfMarginX, d.y-16, a4WidthPt-2*pdfMarginX)
		fmt.Fprintf(&buf, "BT\n/F2 10 Tf\n0.72 0.12 0.12 rg\n%.2f %.2f Td\n(%s) Tj\nET\n",
			pdfMarginX+8, d.y-9, pdfEscape(d.watermark))
		d.y -= 30
	}
}

func (d *pdfDoc) ensureSpace(need float64) {
	if d.y-need < pdfMinY {
		d.addPage()
	}
}

func (d *pdfDoc) writeTitle(text string) {
	d.ensureSpace(34)
	lines := wrapText(text, 56)
	for _, line := range lines {
		fmt.Fprintf(d.cur, "BT\n/F2 15 Tf\n0.08 0.12 0.20 rg\n%.2f %.2f Td\n(%s) Tj\nET\n",
			pdfMarginX, d.y, pdfEscape(line))
		d.y -= 20
	}
	d.y -= 4
}

func (d *pdfDoc) writeSubtitle(text string) {
	d.ensureSpace(18)
	for _, line := range wrapText(text, 88) {
		fmt.Fprintf(d.cur, "BT\n/F1 9.5 Tf\n0.35 0.40 0.48 rg\n%.2f %.2f Td\n(%s) Tj\nET\n",
			pdfMarginX, d.y, pdfEscape(line))
		d.y -= 13
	}
	d.y -= 4
}

func (d *pdfDoc) writeRule() {
	d.ensureSpace(12)
	fmt.Fprintf(d.cur, "q\n0.78 0.82 0.88 RG\n0.8 w\n%.2f %.2f m %.2f %.2f l S\nQ\n",
		pdfMarginX, d.y, a4WidthPt-pdfMarginX, d.y)
	d.y -= 12
}

func (d *pdfDoc) writeHeading(text string) {
	d.ensureSpace(26)
	d.y -= 4
	for _, line := range wrapText(text, 76) {
		fmt.Fprintf(d.cur, "BT\n/F2 11 Tf\n0.10 0.18 0.34 rg\n%.2f %.2f Td\n(%s) Tj\nET\n",
			pdfMarginX, d.y, pdfEscape(line))
		d.y -= 15
	}
	d.y -= 2
}

func (d *pdfDoc) writeParagraph(text string) {
	for _, para := range strings.Split(text, "\n") {
		para = strings.TrimSpace(para)
		if para == "" {
			d.y -= 6
			continue
		}
		for _, line := range wrapText(para, 90) {
			d.ensureSpace(14)
			fmt.Fprintf(d.cur, "BT\n/F1 9.5 Tf\n0.12 0.14 0.18 rg\n%.2f %.2f Td\n(%s) Tj\nET\n",
				pdfMarginX, d.y, pdfEscape(line))
			d.y -= 13
		}
	}
	d.y -= 4
}

func (d *pdfDoc) writeKV(label, value string) {
	full := label + ": " + value
	lines := wrapText(full, 90)
	for i, line := range lines {
		d.ensureSpace(14)
		font := "/F1"
		if i == 0 {
			// Render label bold + value regular on first line when it fits cleanly.
			prefix := label + ": "
			if strings.HasPrefix(line, prefix) {
				valPart := strings.TrimPrefix(line, prefix)
				fmt.Fprintf(d.cur, "BT\n/F2 9.5 Tf\n0.12 0.14 0.18 rg\n%.2f %.2f Td\n(%s) Tj\n/F1 9.5 Tf\n(%s) Tj\nET\n",
					pdfMarginX, d.y, pdfEscape(prefix), pdfEscape(valPart))
				d.y -= 13
				continue
			}
		}
		fmt.Fprintf(d.cur, "BT\n%s 9.5 Tf\n0.12 0.14 0.18 rg\n%.2f %.2f Td\n(%s) Tj\nET\n",
			font, pdfMarginX+10, d.y, pdfEscape(line))
		d.y -= 13
	}
}

func (d *pdfDoc) writeBullet(text string) {
	lines := wrapText(text, 86)
	for i, line := range lines {
		d.ensureSpace(14)
		prefix := "  "
		if i == 0 {
			prefix = "- "
		}
		fmt.Fprintf(d.cur, "BT\n/F1 9.5 Tf\n0.12 0.14 0.18 rg\n%.2f %.2f Td\n(%s) Tj\nET\n",
			pdfMarginX+8, d.y, pdfEscape(prefix+line))
		d.y -= 13
	}
}

func (d *pdfDoc) writeSpacer(pt float64) {
	d.y -= pt
}

func (d *pdfDoc) bytes() []byte {
	// Add deterministic footer on every page.
	total := len(d.pages)
	for i, p := range d.pages {
		footer := fmt.Sprintf("%s  |  Page %d of %d", d.title, i+1, total)
		fmt.Fprintf(p, "q\n0.85 0.87 0.90 RG\n0.5 w\n%.2f 40 m %.2f 40 l S\nQ\n",
			pdfMarginX, a4WidthPt-pdfMarginX)
		fmt.Fprintf(p, "BT\n/F1 8 Tf\n0.45 0.48 0.54 rg\n%.2f 28 Td\n(%s) Tj\nET\n",
			pdfMarginX, pdfEscape(footer))
	}

	// Object layout:
	// 1: Catalog
	// 2: Pages
	// 3: Font F1 (Helvetica, WinAnsiEncoding)
	// 4: Font F2 (Helvetica-Bold, WinAnsiEncoding)
	// 5..: pairs of (Page, Compressed Stream)
	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")

	offsets := []int{0} // 1-indexed
	writeObj := func(id int, body []byte) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n", id)
		out.Write(body)
		out.WriteString("\nendobj\n")
	}

	kids := make([]string, 0, total)
	for i := 0; i < total; i++ {
		pageObjID := 5 + i*2
		kids = append(kids, fmt.Sprintf("%d 0 R", pageObjID))
	}

	writeObj(1, []byte("<< /Type /Catalog /Pages 2 0 R >>"))
	writeObj(2, []byte(fmt.Sprintf("<< /Type /Pages /Kids [ %s ] /Count %d >>", strings.Join(kids, " "), total)))
	writeObj(3, []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"))
	writeObj(4, []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"))

	for i, p := range d.pages {
		pageObjID := 5 + i*2
		streamObjID := pageObjID + 1
		writeObj(pageObjID, []byte(fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			a4WidthPt, a4HeightPt, streamObjID,
		)))

		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		_, _ = zw.Write(p.Bytes())
		_ = zw.Close()

		var sObj bytes.Buffer
		fmt.Fprintf(&sObj, "<< /Length %d /Filter /FlateDecode >>\nstream\n", zbuf.Len())
		sObj.Write(zbuf.Bytes())
		sObj.WriteString("\nendstream")
		writeObj(streamObjID, sObj.Bytes())
	}

	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n", len(offsets))
	out.WriteString("0000000000 65535 f \n")
	for i := 1; i < len(offsets); i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xrefOffset)
	return out.Bytes()
}

func wrapText(s string, maxCols int) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if maxCols < 20 {
		maxCols = 20
	}
	words := strings.Fields(s)
	var lines []string
	var cur strings.Builder
	for _, w := range words {
		if len(w) > maxCols {
			if cur.Len() > 0 {
				lines = append(lines, cur.String())
				cur.Reset()
			}
			for len(w) > maxCols {
				lines = append(lines, w[:maxCols])
				w = w[maxCols:]
			}
			if w != "" {
				cur.WriteString(w)
			}
			continue
		}
		if cur.Len() == 0 {
			cur.WriteString(w)
		} else if cur.Len()+1+len(w) <= maxCols {
			cur.WriteByte(' ')
			cur.WriteString(w)
		} else {
			lines = append(lines, cur.String())
			cur.Reset()
			cur.WriteString(w)
		}
	}
	if cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}

// pdfEscape maps Unicode runes into WinAnsiEncoding bytes and escapes PDF string delimiters.
func pdfEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '(':
			b.WriteString(`\(`)
		case ')':
			b.WriteString(`\)`)
		case '\n', '\r', '\t':
			b.WriteByte(' ')
		case '\u20AC': // €
			b.WriteByte(0x80)
		case '\u2013', '\u2014': // en/em dash
			b.WriteByte('-')
		case '\u2018', '\u2019':
			b.WriteByte('\'')
		case '\u201C', '\u201D':
			b.WriteByte('"')
		case '\u2026':
			b.WriteString("...")
		case '\u011E': // Ğ
			b.WriteByte('G')
		case '\u011F': // ğ
			b.WriteByte('g')
		case '\u0130': // İ
			b.WriteByte('I')
		case '\u0131': // ı
			b.WriteByte('i')
		case '\u015E': // Ş
			b.WriteByte('S')
		case '\u015F': // ş
			b.WriteByte('s')
		case '\u0141': // Ł
			b.WriteByte('L')
		case '\u0142': // ł
			b.WriteByte('l')
		case '\u0106', '\u010C': // Ć, Č
			b.WriteByte('C')
		case '\u0107', '\u010D': // ć, č
			b.WriteByte('c')
		case '\u017D': // Ž
			b.WriteByte('Z')
		case '\u017E': // ž
			b.WriteByte('z')
		default:
			if r >= 0x20 && r <= 0x7E {
				b.WriteByte(byte(r))
			} else if r >= 0xA0 && r <= 0xFF {
				// Latin-1 supplement shares code points with WinAnsiEncoding.
				b.WriteByte(byte(r))
			} else {
				b.WriteByte('?')
			}
		}
	}
	return b.String()
}
