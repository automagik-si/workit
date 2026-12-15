package msgraph

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const calendarSelectFields = "id,subject,start,end,location,organizer,isAllDay,webLink"

// DateTimeTimeZone represents a Microsoft Graph dateTimeTimeZone object.
type DateTimeTimeZone struct {
	DateTime string `json:"date_time"`
	TimeZone string `json:"time_zone,omitempty"`
}

// CalendarEvent is a read-only Microsoft Graph calendar event representation.
type CalendarEvent struct {
	ID        string            `json:"id"`
	Subject   string            `json:"subject"`
	Start     *DateTimeTimeZone `json:"start,omitempty"`
	End       *DateTimeTimeZone `json:"end,omitempty"`
	Location  string            `json:"location,omitempty"`
	Organizer *EmailAddress     `json:"organizer,omitempty"`
	IsAllDay  bool              `json:"is_all_day,omitempty"`
	WebLink   string            `json:"web_link,omitempty"`
}

// ScheduleItem represents a busy/tentative/oof interval in a user's schedule.
type ScheduleItem struct {
	Status  string            `json:"status"`
	Subject string            `json:"subject,omitempty"`
	Start   *DateTimeTimeZone `json:"start,omitempty"`
	End     *DateTimeTimeZone `json:"end,omitempty"`
}

// ScheduleInfo represents free/busy availability for a single user or resource.
type ScheduleInfo struct {
	ScheduleID       string         `json:"schedule_id"`
	AvailabilityView string         `json:"availability_view,omitempty"`
	ScheduleItems    []ScheduleItem `json:"schedule_items,omitempty"`
	Error            string         `json:"error,omitempty"`
}

type graphDateTimeTimeZone struct {
	DateTime string `json:"dateTime"` //nolint:tagliatelle // Microsoft Graph API schema.
	TimeZone string `json:"timeZone"` //nolint:tagliatelle // Microsoft Graph API schema.
}

type graphLocation struct {
	DisplayName string `json:"displayName"` //nolint:tagliatelle // Microsoft Graph API schema.
}

type graphCalendarEvent struct {
	ID        string                 `json:"id"`
	Subject   string                 `json:"subject"`
	Start     *graphDateTimeTimeZone `json:"start"`
	End       *graphDateTimeTimeZone `json:"end"`
	Location  *graphLocation         `json:"location"`
	Organizer *graphRecipient        `json:"organizer"`
	IsAllDay  bool                   `json:"isAllDay"` //nolint:tagliatelle // Microsoft Graph API schema.
	WebLink   string                 `json:"webLink"`  //nolint:tagliatelle // Microsoft Graph API schema.
}

type graphEventsResponse struct {
	Value []graphCalendarEvent `json:"value"`
}

type graphScheduleRequest struct {
	Schedules                []string              `json:"schedules"`
	StartTime                graphDateTimeTimeZone `json:"startTime"`                //nolint:tagliatelle // Microsoft Graph API schema.
	EndTime                  graphDateTimeTimeZone `json:"endTime"`                  //nolint:tagliatelle // Microsoft Graph API schema.
	AvailabilityViewInterval int                   `json:"availabilityViewInterval"` //nolint:tagliatelle // Microsoft Graph API schema.
}

type graphScheduleItem struct {
	Status  string                 `json:"status"`
	Subject string                 `json:"subject"`
	Start   *graphDateTimeTimeZone `json:"start"`
	End     *graphDateTimeTimeZone `json:"end"`
}

type graphScheduleError struct {
	Message string `json:"message"`
}

type graphScheduleInfo struct {
	ScheduleID       string              `json:"scheduleId"`       //nolint:tagliatelle // Microsoft Graph API schema.
	AvailabilityView string              `json:"availabilityView"` //nolint:tagliatelle // Microsoft Graph API schema.
	ScheduleItems    []graphScheduleItem `json:"scheduleItems"`    //nolint:tagliatelle // Microsoft Graph API schema.
	Error            *graphScheduleError `json:"error"`
}

type graphScheduleResponse struct {
	Value []graphScheduleInfo `json:"value"`
}

func (dt *graphDateTimeTimeZone) toDomain() *DateTimeTimeZone {
	if dt == nil {
		return nil
	}

	return &DateTimeTimeZone{
		DateTime: dt.DateTime,
		TimeZone: dt.TimeZone,
	}
}

func (e graphCalendarEvent) toDomain() CalendarEvent {
	out := CalendarEvent{
		ID:       e.ID,
		Subject:  e.Subject,
		Start:    e.Start.toDomain(),
		End:      e.End.toDomain(),
		IsAllDay: e.IsAllDay,
		WebLink:  e.WebLink,
	}

	if e.Location != nil {
		out.Location = e.Location.DisplayName
	}

	if e.Organizer != nil && e.Organizer.EmailAddress != nil {
		out.Organizer = &EmailAddress{
			Name:    e.Organizer.EmailAddress.Name,
			Address: e.Organizer.EmailAddress.Address,
		}
	}

	return out
}

// ListCalendarEvents lists calendar events via /me/calendarView (when from and to are provided)
// or /me/events (when both are omitted).
func (c *Client) ListCalendarEvents(ctx context.Context, from, to string, top int) ([]CalendarEvent, error) {
	if top <= 0 {
		top = 10
	}

	fromTrimmed := strings.TrimSpace(from)
	toTrimmed := strings.TrimSpace(to)

	if (fromTrimmed == "") != (toTrimmed == "") {
		return nil, ErrInvalidTimeRange
	}

	params := url.Values{}
	params.Set("$top", strconv.Itoa(top))
	params.Set("$select", calendarSelectFields)

	endpoint := "/me/events?"
	if fromTrimmed != "" && toTrimmed != "" {
		endpoint = "/me/calendarView?"

		params.Set("startDateTime", fromTrimmed)
		params.Set("endDateTime", toTrimmed)
	}

	var resp graphEventsResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint+params.Encode(), nil, nil, &resp); err != nil {
		return nil, err
	}

	out := make([]CalendarEvent, 0, len(resp.Value))
	for _, ev := range resp.Value {
		out = append(out, ev.toDomain())
	}

	return out, nil
}

// GetFreeBusy queries read-only free/busy schedule availability via POST /me/calendar/getSchedule.
func (c *Client) GetFreeBusy(ctx context.Context, users []string, from, to string) ([]ScheduleInfo, error) {
	cleaned := make([]string, 0, len(users))
	for _, u := range users {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}

	if len(cleaned) == 0 {
		return nil, ErrMissingScheduleUsers
	}

	fromTrimmed := strings.TrimSpace(from)
	toTrimmed := strings.TrimSpace(to)

	if fromTrimmed == "" || toTrimmed == "" {
		return nil, ErrInvalidTimeRange
	}

	reqBody := graphScheduleRequest{
		Schedules: cleaned,
		StartTime: graphDateTimeTimeZone{
			DateTime: fromTrimmed,
			TimeZone: "UTC",
		},
		EndTime: graphDateTimeTimeZone{
			DateTime: toTrimmed,
			TimeZone: "UTC",
		},
		AvailabilityViewInterval: 30,
	}

	var resp graphScheduleResponse
	if err := c.doJSON(ctx, http.MethodPost, "/me/calendar/getSchedule", reqBody, nil, &resp); err != nil {
		return nil, err
	}

	out := make([]ScheduleInfo, 0, len(resp.Value))
	for _, s := range resp.Value {
		items := make([]ScheduleItem, 0, len(s.ScheduleItems))
		for _, item := range s.ScheduleItems {
			items = append(items, ScheduleItem{
				Status:  item.Status,
				Subject: item.Subject,
				Start:   item.Start.toDomain(),
				End:     item.End.toDomain(),
			})
		}

		info := ScheduleInfo{
			ScheduleID:       s.ScheduleID,
			AvailabilityView: s.AvailabilityView,
			ScheduleItems:    items,
		}
		if s.Error != nil {
			info.Error = s.Error.Message
		}

		out = append(out, info)
	}

	return out, nil
}

// ProbeCalendar runs a lightweight, metadata-only reachability check against M365 calendar,
// discarding any event identifiers or content.
func (c *Client) ProbeCalendar(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodGet, "/me/events?$top=1&$select=id", nil, nil, nil)
}
