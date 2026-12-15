package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"google.golang.org/api/slides/v1"

	"github.com/automagik-si/workit/internal/ui"
)

type SlidesUpdateNotesCmd struct {
	PresentationID string  `arg:"" name:"presentationId" help:"Presentation ID"`
	SlideID        string  `arg:"" name:"slideId" help:"Slide object ID"`
	Notes          *string `name:"notes" help:"Speaker notes text (use --notes '' to clear notes)"`
	NotesFile      string  `name:"notes-file" help:"Path to file containing speaker notes" type:"existingfile"`
}

func (c *SlidesUpdateNotesCmd) Run(ctx context.Context, flags *RootFlags) error {
	u := ui.FromContext(ctx)

	// Resolve notes: --notes-file takes precedence over --notes.
	var notes string
	updateNotes := false
	if c.NotesFile != "" {
		data, err := os.ReadFile(c.NotesFile)
		if err != nil {
			return fmt.Errorf("read notes file: %w", err)
		}
		notes = string(data)
		updateNotes = true
	} else if c.Notes != nil {
		notes = *c.Notes
		updateNotes = true
	}

	if !updateNotes {
		return usage("provide --notes or --notes-file")
	}

	account, err := requireAccount(flags)
	if err != nil {
		return err
	}

	presentationID := strings.TrimSpace(c.PresentationID)
	if presentationID == "" {
		return usage("empty presentationId")
	}
	slideID := strings.TrimSpace(c.SlideID)
	if slideID == "" {
		return usage("empty slideId")
	}

	slidesSvc, err := newSlidesService(ctx, account)
	if err != nil {
		return err
	}

	pres, err := slidesSvc.Presentations.Get(presentationID).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("get presentation: %w", err)
	}

	// Find the target slide.
	var found bool
	var notesPage *slides.Page
	var notesObjectID string
	for _, s := range pres.Slides {
		if s.ObjectId != slideID {
			continue
		}
		found = true
		if s.SlideProperties != nil && s.SlideProperties.NotesPage != nil {
			notesPage = s.SlideProperties.NotesPage
			if notesPage.NotesProperties != nil {
				notesObjectID = notesPage.NotesProperties.SpeakerNotesObjectId
			}
			if notesObjectID == "" {
				for _, el := range notesPage.PageElements {
					if el.Shape != nil && el.Shape.Placeholder != nil &&
						el.Shape.Placeholder.Type == placeholderTypeBody {
						notesObjectID = el.ObjectId
						break
					}
				}
			}
		}
		break
	}

	if !found {
		return fmt.Errorf("slide %q not found in presentation", slideID)
	}
	if notesObjectID == "" {
		return fmt.Errorf("could not find speaker notes placeholder on slide %s", slideID)
	}

	var requests []*slides.Request
	if speakerNotesHasText(notesPage, notesObjectID) {
		requests = append(requests, &slides.Request{
			DeleteText: &slides.DeleteTextRequest{
				ObjectId: notesObjectID,
				TextRange: &slides.Range{
					Type: "ALL",
				},
			},
		})
	}
	if notes != "" {
		requests = append(requests, &slides.Request{
			InsertText: &slides.InsertTextRequest{
				ObjectId: notesObjectID,
				Text:     notes,
			},
		})
	}

	if len(requests) > 0 {
		_, err = slidesSvc.Presentations.BatchUpdate(presentationID, &slides.BatchUpdatePresentationRequest{
			Requests: requests,
		}).Context(ctx).Do()
		if err != nil {
			return fmt.Errorf("update speaker notes: %w", err)
		}
	}

	u.Out().Printf("Updated notes on slide %s", slideID)
	return nil
}

// speakerNotesHasText reports whether the speaker notes shape on notesPage
// contains any deletable text. Google Slides text shapes always end with a
// non-deletable trailing "\n", so a shape with no text content or only a
// single "\n" has an empty deletable range [0, 0) that causes DeleteText(ALL)
// to fail with HTTP 400.
func speakerNotesHasText(notesPage *slides.Page, notesObjectID string) bool {
	if notesPage == nil || notesObjectID == "" {
		return false
	}
	for _, el := range notesPage.PageElements {
		if el == nil || el.ObjectId != notesObjectID {
			continue
		}
		if el.Shape == nil || el.Shape.Text == nil {
			return false
		}
		var b strings.Builder
		for _, te := range el.Shape.Text.TextElements {
			if te == nil {
				continue
			}
			if te.TextRun != nil {
				b.WriteString(te.TextRun.Content)
			} else if te.AutoText != nil {
				return true
			}
		}
		text := b.String()
		return text != "" && text != "\n"
	}
	return false
}
