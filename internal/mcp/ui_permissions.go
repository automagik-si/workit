package mcp

import "strings"

type capability struct {
	Title       string
	Description string
}

func providerDisplayName(provider Provider) string {
	switch provider {
	case ProviderGoogle:
		return "Google"
	case ProviderM365:
		return "Microsoft 365"
	default:
		return string(provider)
	}
}

// The consent copy follows the actual grants on the ticket. Service names and
// the readonly flag alone miss grants such as Drive access requested by Docs.
var connectionScopeCapabilities = map[string]capability{
	"openid":                                    {"Identify your account", "Confirm which account you connect."},
	"email":                                     {"Identify your account", "Confirm which account you connect."},
	"userinfo.email":                            {"Identify your account", "Confirm which account you connect."},
	"user.read":                                 {"Read your profile", "Read your name and email address to identify your account."},
	"profile":                                   {"Read your profile", "Read basic account profile information."},
	"offline_access":                            {"Stay connected", "Keep access when you are away until you disconnect or revoke it."},
	"mail.read":                                 {"Read Outlook mail", "View messages in your mailbox."},
	"calendars.read":                            {"Read Outlook calendars", "View your calendars and events."},
	"gmail.readonly":                            {"Read Gmail", "View messages and labels."},
	"gmail.modify":                              {"Manage Gmail", "Read, send, label, and move messages to trash."},
	"calendar.readonly":                         {"Read Google Calendar", "View your calendars and events."},
	"calendar":                                  {"Manage Google Calendar", "View and change calendars and events."},
	"drive.file":                                {"Work with selected Drive files", "Create files and read, edit, or delete files you use with Workit."},
	"drive.readonly":                            {"Read Google Drive", "View and download Drive files you can access."},
	"drive":                                     {"Manage Google Drive", "View, create, edit, and delete Drive files you can access."},
	"documents.readonly":                        {"Read Google Docs", "View your documents."},
	"documents":                                 {"Edit Google Docs", "View, create, and edit documents."},
	"presentations.readonly":                    {"Read Google Slides", "View your presentations."},
	"presentations":                             {"Edit Google Slides", "View, create, and edit presentations."},
	"spreadsheets.readonly":                     {"Read Google Sheets", "View your spreadsheets."},
	"spreadsheets":                              {"Edit Google Sheets", "View, create, and edit spreadsheets."},
	"contacts.readonly":                         {"Read Google Contacts", "View your saved contacts."},
	"contacts":                                  {"Manage Google Contacts", "View, create, edit, and delete saved contacts."},
	"tasks.readonly":                            {"Read Google Tasks", "View your tasks and task lists."},
	"tasks":                                     {"Manage Google Tasks", "View, create, edit, and delete tasks and task lists."},
	"keep.readonly":                             {"Read Google Keep", "View your notes and lists."},
	"keep":                                      {"Manage Google Keep", "View, create, and delete notes and manage sharing."},
	"forms.body.readonly":                       {"Read Google Forms", "View forms and questions."},
	"forms.body":                                {"Edit Google Forms", "View, create, and edit forms and questions."},
	"forms.responses.readonly":                  {"Read form responses", "View responses submitted to your forms."},
	"script.projects.readonly":                  {"Read Apps Script projects", "View projects and their source code."},
	"script.projects":                           {"Edit Apps Script projects", "View, create, and edit script projects."},
	"script.deployments.readonly":               {"Read Apps Script deployments", "View project deployments."},
	"script.deployments":                        {"Manage Apps Script deployments", "View, create, edit, and delete deployments."},
	"script.processes":                          {"Read Apps Script executions", "View execution activity and status."},
	"cloud-identity.groups.readonly":            {"Read Google Groups", "View groups and memberships you can access."},
	"chat.spaces.readonly":                      {"Read Chat spaces", "View your spaces and conversations."},
	"chat.spaces":                               {"Manage Chat spaces", "View, create, update, and delete spaces where you have permission."},
	"chat.messages.readonly":                    {"Read Chat messages", "View messages and reactions."},
	"chat.messages":                             {"Manage Chat messages", "View, send, edit, and delete messages where you have permission."},
	"chat.memberships.readonly":                 {"Read Chat memberships", "View who belongs to your spaces."},
	"chat.memberships":                          {"Manage Chat memberships", "View, add, and remove space members where you have permission."},
	"chat.users.readstate.readonly":             {"Read Chat read status", "See which conversations you have read."},
	"classroom.courses.readonly":                {"Read Classroom courses", "View your classes."},
	"classroom.courses":                         {"Manage Classroom courses", "View, create, and change classes."},
	"classroom.rosters.readonly":                {"Read Classroom rosters", "View teachers and students in classes."},
	"classroom.rosters":                         {"Manage Classroom rosters", "View and change class enrollment."},
	"classroom.coursework.students":             {"Manage Classroom assignments", "View and change coursework, student submissions, and grades where permitted."},
	"classroom.coursework.me":                   {"Manage your Classroom work", "View coursework and grades and make changes to your submissions."},
	"classroom.coursework.students.readonly":    {"Read student coursework", "View student coursework, submissions, and grades."},
	"classroom.coursework.me.readonly":          {"Read your Classroom work", "View your coursework, submissions, and grades."},
	"classroom.courseworkmaterials.readonly":    {"Read Classroom materials", "View course materials."},
	"classroom.courseworkmaterials":             {"Manage Classroom materials", "View, post, and change course materials."},
	"classroom.announcements.readonly":          {"Read Classroom announcements", "View announcements in your classes."},
	"classroom.announcements":                   {"Manage Classroom announcements", "View, post, and change announcements."},
	"classroom.topics.readonly":                 {"Read Classroom topics", "View course topics."},
	"classroom.topics":                          {"Manage Classroom topics", "View, create, and change course topics."},
	"classroom.guardianlinks.students":          {"Manage Classroom guardians", "View and manage student guardian links and invitations."},
	"classroom.guardianlinks.students.readonly": {"Read Classroom guardians", "View students' guardian links."},
	"classroom.profile.emails":                  {"Read Classroom contact details", "View class members' email addresses and profile photos."},
	"classroom.profile.photos":                  {"Read Classroom contact details", "View class members' email addresses and profile photos."},
}

func connectionCapabilities(provider Provider, scopes []string) []capability {
	items := make([]capability, 0, len(scopes)+1)
	seen := make(map[capability]bool, len(scopes))

	for _, scope := range scopes {
		name := strings.ToLower(strings.TrimPrefix(scope, "https://www.googleapis.com/auth/"))
		item, known := connectionScopeCapabilities[name]

		if !known {
			item = capability{"Additional provider permission", scope}
		}

		if !seen[item] {
			items = append(items, item)
			seen[item] = true
		}
	}

	// Google requests offline access through an authorization parameter.
	if provider == ProviderGoogle {
		items = append(items, connectionScopeCapabilities["offline_access"])
	}

	return items
}

func oauthCapabilities(scopes []string) []capability {
	items := make([]capability, 0, len(scopes))

	for _, scope := range scopes {
		switch scope {
		case scopeRead:
			items = append(items, capability{"Read workspace data", "Use Workit to look up data from linked accounts."})
		case scopeWrite:
			items = append(items, capability{
				"Read and make changes",
				"Read linked workspace data, run write tools, and manage account connections where permitted.",
			})
		}
	}

	return items
}
