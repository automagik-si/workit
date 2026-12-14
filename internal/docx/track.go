package docx

import (
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// Constants for tracked-change element tags.
const (
	tagDel = "del"
	tagIns = "ins"
)

// TrackReplace finds all occurrences of old text and wraps the changes as
// OOXML tracked modifications (<w:del>/<w:ins>). Each replacement records the
// author and a timestamp. Only the matched text is wrapped; surrounding text
// in the same run preserves its original formatting.
// Returns the number of replacements made.
func TrackReplace(session *EditSession, old, newText, author string) (int, error) {
	if old == "" {
		return 0, errOldTextEmpty
	}

	doc, err := session.Part("word/document.xml")
	if err != nil {
		return 0, err
	}

	body := findBody(doc)
	if body == nil {
		return 0, errNoBody
	}

	// Find max existing tracked-change ID so we can allocate new ones.
	nextID := maxTrackedChangeID(body) + 1

	now := time.Now().UTC().Format("2006-01-02T15:04:05Z")

	count := 0

	for _, child := range body.ChildElements() {
		switch child.Tag {
		case "p":
			n := trackReplaceParagraph(child, old, newText, author, now, &nextID)
			count += n
		case tagTbl:
			n := trackReplaceInTable(child, old, newText, author, now, &nextID)
			count += n
		}
	}

	if count > 0 {
		session.MarkDirty("word/document.xml")
	}

	return count, nil
}

// CountTrackReplaceMatches counts all non-overlapping occurrences of old text
// that TrackReplace would modify (body paragraphs and table cells, without
// matching across tracked-revision boundaries) without mutating the document.
func CountTrackReplaceMatches(session *EditSession, old string) (int, error) {
	if old == "" {
		return 0, errOldTextEmpty
	}

	doc, err := session.Part("word/document.xml")
	if err != nil {
		return 0, err
	}

	body := findBody(doc)
	if body == nil {
		return 0, errNoBody
	}

	count := 0

	for _, child := range body.ChildElements() {
		switch child.Tag {
		case "p":
			count += countTrackReplaceParagraph(child, old)
		case tagTbl:
			count += countTrackReplaceInTable(child, old)
		}
	}

	return count, nil
}

// AcceptChanges accepts all tracked changes in the document.
// It removes <w:del> elements entirely and unwraps <w:ins> (keeping their content).
func AcceptChanges(session *EditSession) error {
	doc, err := session.Part("word/document.xml")
	if err != nil {
		return err
	}

	body := findBody(doc)
	if body == nil {
		return errNoBody
	}

	acceptInElement(body)
	session.MarkDirty("word/document.xml")

	return nil
}

// RejectChanges rejects all tracked changes in the document.
// It removes <w:ins> elements entirely and unwraps <w:del> (converting
// <w:delText> to <w:t> and keeping their content).
func RejectChanges(session *EditSession) error {
	doc, err := session.Part("word/document.xml")
	if err != nil {
		return err
	}

	body := findBody(doc)
	if body == nil {
		return errNoBody
	}

	rejectInElement(body)
	session.MarkDirty("word/document.xml")

	return nil
}

// trackReplaceInTable recurses into table rows/cells.
func trackReplaceInTable(tbl *etree.Element, old, newText, author, date string, nextID *int) int {
	count := 0

	for _, tr := range tbl.ChildElements() {
		if tr.Tag != "tr" {
			continue
		}

		for _, tc := range tr.ChildElements() {
			if tc.Tag != "tc" {
				continue
			}

			for _, p := range tc.ChildElements() {
				if p.Tag == "p" {
					count += trackReplaceParagraph(p, old, newText, author, date, nextID)
				}
			}
		}
	}

	return count
}

type trackRunInfo struct {
	elem     *etree.Element
	text     string
	startPos int
}

type plannedTrackMatch struct {
	start       int
	end         int
	firstRunIdx int
	lastRunIdx  int
}

// isTrackRunBoundary returns true for paragraph child elements that separate
// plain text runs into distinct matchable segments (such as tracked revisions
// or inline containers that may hold intervening visible text).
func isTrackRunBoundary(tag string) bool {
	switch tag {
	case tagDel, tagIns, "moveFrom", "moveTo", "hyperlink", "fldSimple", "sdt", "smartTag":
		return true
	default:
		return false
	}
}

// extractPlainTrackRunText returns the text and true if r is a plain text run
// eligible for tracked replacement: all child elements must be <w:rPr> (before
// text) or a single contiguous <w:t> element. Any run containing structural
// children (<w:tab/>, <w:br/>, <w:cr/>, <w:drawing>, etc.) or multiple <w:t>
// elements returns ("", false) so callers treat it as a hard segment boundary
// and never mutate or merge across it.
func extractPlainTrackRunText(r *etree.Element) (string, bool) {
	var (
		text   string
		tCount int
	)

	for _, child := range r.ChildElements() {
		switch child.Tag {
		case "rPr":
			if tCount > 0 {
				return "", false
			}
		case "t":
			tCount++
			if tCount > 1 {
				return "", false
			}

			text = child.Text()
		default:
			return "", false
		}
	}

	return text, true
}

// collectParagraphRunSegments groups contiguous plain <w:r> elements in p into
// matchable segments, treating tracked revisions (<w:ins>, <w:del>, etc.),
// inline containers, and mixed/structural runs as hard text-run boundaries.
func collectParagraphRunSegments(p *etree.Element) [][]trackRunInfo {
	var (
		segments [][]trackRunInfo
		current  []trackRunInfo
		pos      int
	)

	flush := func() {
		if len(current) > 0 {
			segments = append(segments, current)
			current = nil
			pos = 0
		}
	}

	for _, child := range p.ChildElements() {
		if isTrackRunBoundary(child.Tag) {
			flush()

			continue
		}

		if child.Tag != "r" {
			continue
		}

		text, plain := extractPlainTrackRunText(child)
		if !plain {
			flush()

			continue
		}

		if text == "" {
			continue
		}

		current = append(current, trackRunInfo{elem: child, text: text, startPos: pos})
		pos += len(text)
	}

	flush()

	return segments
}

func countTrackReplaceInTable(tbl *etree.Element, old string) int {
	count := 0

	for _, tr := range tbl.ChildElements() {
		if tr.Tag != "tr" {
			continue
		}

		for _, tc := range tr.ChildElements() {
			if tc.Tag != "tc" {
				continue
			}

			for _, p := range tc.ChildElements() {
				if p.Tag == "p" {
					count += countTrackReplaceParagraph(p, old)
				}
			}
		}
	}

	return count
}

func countTrackReplaceParagraph(p *etree.Element, old string) int {
	count := 0

	for _, seg := range collectParagraphRunSegments(p) {
		count += strings.Count(concatTrackRuns(seg), old)
	}

	return count
}

func concatTrackRuns(runs []trackRunInfo) string {
	if len(runs) == 0 {
		return ""
	}

	if len(runs) == 1 {
		return runs[0].text
	}

	last := runs[len(runs)-1]
	buf := make([]byte, 0, last.startPos+len(last.text))

	for _, r := range runs {
		buf = append(buf, r.text...)
	}

	return string(buf)
}

// trackReplaceParagraph handles tracked replacement within a single paragraph.
func trackReplaceParagraph(p *etree.Element, old, newText, author, date string, nextID *int) int {
	segments := collectParagraphRunSegments(p)
	total := 0

	for _, seg := range segments {
		total += trackReplaceSegment(p, seg, old, newText, author, date, nextID)
	}

	return total
}

// trackReplaceSegment plans all non-overlapping matches across a contiguous
// plain-run segment before mutating XML, grouping overlapping run spans into
// disjoint clusters so no detached run is ever mutated or re-indexed.
func trackReplaceSegment(p *etree.Element, runs []trackRunInfo, old, newText, author, date string, nextID *int) int {
	if len(runs) == 0 {
		return 0
	}

	matches := findAllOccurrences(concatTrackRuns(runs), old)
	if len(matches) == 0 {
		return 0
	}

	planned := make([]plannedTrackMatch, 0, len(matches))

	for _, matchStart := range matches {
		matchEnd := matchStart + len(old)
		firstRunIdx := -1
		lastRunIdx := -1

		for j, r := range runs {
			runEnd := r.startPos + len(r.text)
			if firstRunIdx == -1 && matchStart >= r.startPos && matchStart < runEnd {
				firstRunIdx = j
			}

			if matchEnd > r.startPos && matchEnd <= runEnd {
				lastRunIdx = j

				break
			}
		}

		if firstRunIdx == -1 || lastRunIdx == -1 {
			continue
		}

		planned = append(planned, plannedTrackMatch{
			start:       matchStart,
			end:         matchEnd,
			firstRunIdx: firstRunIdx,
			lastRunIdx:  lastRunIdx,
		})
	}

	if len(planned) == 0 {
		return 0
	}

	// Group consecutive matches that share any run into disjoint run clusters.
	for i := 0; i < len(planned); {
		clusterFirstRun := planned[i].firstRunIdx
		clusterLastRun := planned[i].lastRunIdx
		j := i + 1

		for j < len(planned) && planned[j].firstRunIdx <= clusterLastRun {
			if planned[j].lastRunIdx > clusterLastRun {
				clusterLastRun = planned[j].lastRunIdx
			}

			j++
		}

		applyTrackMatchCluster(p, runs, clusterFirstRun, clusterLastRun, planned[i:j], old, newText, author, date, nextID)
		i = j
	}

	return len(planned)
}

func applyTrackMatchCluster(
	p *etree.Element,
	runs []trackRunInfo,
	clusterFirstRun int,
	clusterLastRun int,
	cluster []plannedTrackMatch,
	old string,
	newText string,
	author string,
	date string,
	nextID *int,
) {
	refIndex := runs[clusterFirstRun].elem.Index()
	if refIndex < 0 {
		return
	}

	clusterEnd := runs[clusterLastRun].startPos + len(runs[clusterLastRun].text)
	cursor := runs[clusterFirstRun].startPos

	var newNodes []*etree.Element

	appendUnmatched := func(fromPos, toPos int) {
		if fromPos >= toPos {
			return
		}

		for j := clusterFirstRun; j <= clusterLastRun; j++ {
			r := runs[j]
			rStart := r.startPos
			rEnd := r.startPos + len(r.text)

			s := max(fromPos, rStart)
			e := min(toPos, rEnd)

			if e > s {
				segRun := r.elem.Copy()
				setRunText(segRun, r.text[s-rStart:e-rStart])
				newNodes = append(newNodes, segRun)
			}
		}
	}

	for _, pm := range cluster {
		appendUnmatched(cursor, pm.start)

		rPr := cloneRunProperties(runs[pm.firstRunIdx].elem)
		del, ins := buildTrackRevisionPair(old, newText, author, date, rPr, nextID)
		newNodes = append(newNodes, del, ins)

		cursor = pm.end
	}

	appendUnmatched(cursor, clusterEnd)

	for k, node := range newNodes {
		p.InsertChildAt(refIndex+k, node)
	}

	for j := clusterFirstRun; j <= clusterLastRun; j++ {
		p.RemoveChild(runs[j].elem)
	}
}

func buildTrackRevisionPair(old, newText, author, date string, rPr *etree.Element, nextID *int) (*etree.Element, *etree.Element) {
	delID := *nextID
	*nextID++

	del := etree.NewElement("w:del")
	del.CreateAttr("w:id", strconv.Itoa(delID))
	del.CreateAttr("w:author", author)
	del.CreateAttr("w:date", date)

	delRun := del.CreateElement("w:r")
	if rPr != nil {
		delRun.AddChild(rPr.Copy())
	}

	delText := delRun.CreateElement("w:delText")
	delText.CreateAttr("xml:space", "preserve")
	delText.SetText(old)

	insID := *nextID
	*nextID++

	ins := etree.NewElement("w:ins")
	ins.CreateAttr("w:id", strconv.Itoa(insID))
	ins.CreateAttr("w:author", author)
	ins.CreateAttr("w:date", date)

	insRun := ins.CreateElement("w:r")
	if rPr != nil {
		insRun.AddChild(rPr.Copy())
	}

	insT := insRun.CreateElement("w:t")
	insT.CreateAttr("xml:space", "preserve")
	insT.SetText(newText)

	return del, ins
}

// acceptInElement recursively processes an element, accepting tracked changes.
func acceptInElement(elem *etree.Element) {
	// Process all child elements. We iterate over children, collecting
	// modifications, then applying them.
	for {
		changed := false

		for _, child := range elem.ChildElements() {
			switch child.Tag {
			case tagDel:
				// Accept: remove the entire <w:del> element.
				elem.RemoveChild(child)
				changed = true
			case tagIns:
				// Accept: unwrap <w:ins> -- move its children into the parent.
				unwrapElement(elem, child)
				changed = true
			default:
				// Recurse into nested elements (paragraphs inside tables, etc.)
				acceptInElement(child)
			}
		}

		if !changed {
			break
		}
	}
}

// rejectInElement recursively processes an element, rejecting tracked changes.
func rejectInElement(elem *etree.Element) {
	for {
		changed := false

		for _, child := range elem.ChildElements() {
			switch child.Tag {
			case tagIns:
				// Reject: remove the entire <w:ins> element.
				elem.RemoveChild(child)
				changed = true
			case tagDel:
				// Reject: unwrap <w:del>, converting <w:delText> to <w:t>.
				convertDelTextToT(child)
				unwrapElement(elem, child)
				changed = true
			default:
				rejectInElement(child)
			}
		}

		if !changed {
			break
		}
	}
}

// unwrapElement replaces `wrapper` in `parent` with wrapper's children.
func unwrapElement(parent, wrapper *etree.Element) {
	idx := wrapper.Index()
	children := append([]*etree.Element{}, wrapper.ChildElements()...)

	// Remove the wrapper first.
	parent.RemoveChild(wrapper)

	// Insert the children at the wrapper's former position.
	for k, c := range children {
		// Detach from old parent.
		wrapper.RemoveChild(c)
		parent.InsertChildAt(idx+k, c)
	}
}

// convertDelTextToT converts all <w:delText> elements inside elem to <w:t>.
func convertDelTextToT(elem *etree.Element) {
	for _, child := range elem.ChildElements() {
		if child.Tag == "delText" {
			child.Tag = "t"
			// Namespace prefix (Space) is inherited from the parent; no change needed.
		}

		convertDelTextToT(child)
	}
}

// maxTrackedChangeID scans an element tree for w:id attributes on w:del/w:ins
// and returns the highest value found.
func maxTrackedChangeID(elem *etree.Element) int {
	maxID := 0

	for _, child := range elem.ChildElements() {
		if child.Tag == tagDel || child.Tag == tagIns {
			if attr := child.SelectAttr("w:id"); attr != nil {
				if id, err := strconv.Atoi(attr.Value); err == nil && id > maxID {
					maxID = id
				}
			}

			// Also check plain "id" for namespace-stripped parsing.
			if attr := child.SelectAttr("id"); attr != nil {
				if id, err := strconv.Atoi(attr.Value); err == nil && id > maxID {
					maxID = id
				}
			}
		}

		childMax := maxTrackedChangeID(child)
		if childMax > maxID {
			maxID = childMax
		}
	}

	return maxID
}

// cloneRunProperties returns a copy of the w:rPr element from a run, or nil if none.
func cloneRunProperties(r *etree.Element) *etree.Element {
	for _, child := range r.ChildElements() {
		if child.Tag == "rPr" {
			return child.Copy()
		}
	}

	return nil
}
