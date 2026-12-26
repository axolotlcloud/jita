package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// Discord posts events to a Discord webhook as embeds. Requester-controlled
// text is shown inside code spans and blocks, so Discord renders it
// literally: no markdown, links, or mentions. Mentions are also disabled
// with allowed_mentions.
type Discord struct {
	name     string
	endpoint string
	client   *http.Client
}

// NewDiscord returns a Discord notifier for the webhook URL endpoint.
func NewDiscord(name, endpoint string) *Discord {
	if name == "" {
		name = "discord"
	}
	return &Discord{name: name, endpoint: endpoint, client: newHTTPClient()}
}

func (d *Discord) Name() string { return d.name }

type discordPayload struct {
	Username        string                 `json:"username"`
	Content         string                 `json:"content"`
	Embeds          []discordEmbed         `json:"embeds"`
	AllowedMentions discordAllowedMentions `json:"allowed_mentions"`
}

type discordAllowedMentions struct {
	Parse []string `json:"parse"`
}

type discordEmbed struct {
	Title       string         `json:"title"`
	URL         string         `json:"url,omitempty"`
	Description string         `json:"description,omitempty"`
	Color       int            `json:"color"`
	Fields      []discordField `json:"fields"`
	Timestamp   string         `json:"timestamp,omitempty"`
}

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

const (
	colorPending = 0xD4A017
	colorHigh    = 0xD9480F
	colorOK      = 0x2F9E44
	colorDenied  = 0xC92A2A
	colorNeutral = 0x868E96
)

// DiscordPayload builds the webhook body for ev.
func DiscordPayload(ev Event) ([]byte, error) {
	embed := discordEmbed{
		URL:    ev.URL,
		Fields: []discordField{},
	}
	if !ev.Time.IsZero() {
		embed.Timestamp = ev.Time.UTC().Format(time.RFC3339)
	}
	target := ev.Target
	if target == "" {
		target = "(none: cluster-wide)"
	}
	embed.Fields = append(embed.Fields,
		discordField{Name: "Requester", Value: discordCode(ev.Requester), Inline: true},
		discordField{Name: "Grant", Value: discordCode(ev.Grant), Inline: true},
		discordField{Name: "Target", Value: discordCode(target), Inline: true},
		discordField{Name: "Duration", Value: discordCode(FormatDuration(ev.Duration)), Inline: true},
	)
	switch ev.Kind {
	case EventCreated:
		embed.Title = "New access request"
		embed.Color = colorPending
		if ev.HighImpact {
			embed.Title = "New high-impact access request"
			embed.Color = colorHigh
		}
		embed.Description = "**Reason** (from the requester)\n" + discordCodeBlock(ev.Reason)
	case EventDecided:
		embed.Title = "Request " + strings.ToLower(Clean(ev.Outcome, 20))
		if ev.Automatic {
			embed.Title += " automatically"
		}
		switch ev.Outcome {
		case "Approved":
			embed.Color = colorOK
		case "Denied", "Revoked":
			embed.Color = colorDenied
		default:
			embed.Color = colorNeutral
		}
		if ev.DecidedBy != "" {
			embed.Fields = append(embed.Fields, discordField{Name: "By", Value: discordCode(ev.DecidedBy), Inline: false})
		}
		if ev.DecidedByName != "" {
			embed.Fields = append(embed.Fields, discordField{Name: "Name from the identity provider", Value: discordCode(ev.DecidedByName), Inline: false})
		}
		if ev.Automatic {
			embed.Fields = append(embed.Fields, discordField{Name: "Automatic approval", Value: discordCode(ev.AutoReason), Inline: false})
		}
	case EventIssued:
		embed.Title = "Credential issued"
	case EventReleased:
		embed.Title = "Grant released"
	case EventExpired:
		embed.Title = "Request expired"
	}
	if ev.BreakGlass {
		embed.Title = "BREAK-GLASS: " + embed.Title
		embed.Color = colorHigh
		embed.Description = "**Reason** (from the requester)\n" + discordCodeBlock(ev.Reason)
		embed.Fields = append(embed.Fields, discordField{Name: "Node endpoints (client defaults)", Value: discordCode(strings.Join(ev.Nodes, ", "))})
		if ev.Approver != "" && ev.Approver != ev.DecidedBy {
			embed.Fields = append(embed.Fields, discordField{Name: "Approver", Value: discordCode(ev.Approver)})
		}
		if ev.ExpiresAt != nil {
			embed.Fields = append(embed.Fields, discordField{Name: "Credential expiry", Value: discordCode(ev.ExpiresAt.UTC().Format(time.RFC3339))})
		}
	}
	embed.Fields = append(embed.Fields, discordField{Name: "Request", Value: discordCode(ev.Name), Inline: false})
	return json.Marshal(discordPayload{
		Username:        "jita",
		Embeds:          []discordEmbed{embed},
		AllowedMentions: discordAllowedMentions{Parse: []string{}},
	})
}

func (d *Discord) Notify(ctx context.Context, ev Event) error {
	body, err := DiscordPayload(ev)
	if err != nil {
		return err
	}
	return post(ctx, d.client, d.endpoint, body, http.Header{"Content-Type": {"application/json"}})
}

// Discord has no escape for backticks inside code spans, so they are
// replaced with a look-alike that can't close the span.
func neutralizeBackticks(s string) string {
	return strings.ReplaceAll(s, "`", "\u02CB")
}

func discordCode(s string) string {
	s = strings.ReplaceAll(Clean(s, 200), "\n", " ")
	s = neutralizeBackticks(s)
	if strings.TrimSpace(s) == "" {
		s = "-"
	}
	return "`" + s + "`"
}

func discordCodeBlock(s string) string {
	s = neutralizeBackticks(Clean(s, 1024))
	if strings.TrimSpace(s) == "" {
		s = "-"
	}
	return "```\n" + s + "\n```"
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }
