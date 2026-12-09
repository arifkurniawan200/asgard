package admin

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

// EncodeAuditEvents serializes AuditEvent records into CSV or JSONL for S3 export.
func EncodeAuditEvents(events []domain.AuditEvent, format domain.ExportFormat) ([]byte, string, string, error) {
	switch format {
	case domain.ExportCSV:
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		if err := w.Write([]string{
			"id", "created_at", "event_type", "actor_user_id", "actor_email",
			"client_ip", "target_host", "target_path", "http_method",
			"decision", "reason", "matched_policy_id", "request_id", "latency_ms",
		}); err != nil {
			return nil, "", "", err
		}
		for _, ev := range events {
			actorID := ""
			if ev.ActorUserID != nil {
				actorID = *ev.ActorUserID
			}
			polID := ""
			if ev.MatchedPolicyID != nil {
				polID = *ev.MatchedPolicyID
			}
			if err := w.Write([]string{
				ev.ID,
				ev.CreatedAt.UTC().Format(time.RFC3339Nano),
				ev.EventType,
				actorID,
				ev.ActorEmail,
				ev.ClientIP,
				ev.TargetHost,
				ev.TargetPath,
				ev.HTTPMethod,
				string(ev.Decision),
				ev.Reason,
				polID,
				ev.RequestID,
				strconv.Itoa(ev.LatencyMS),
			}); err != nil {
				return nil, "", "", err
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return nil, "", "", err
		}
		return buf.Bytes(), "text/csv; charset=utf-8", "csv", nil

	case domain.ExportJSONL:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, ev := range events {
			if err := enc.Encode(ev); err != nil {
				return nil, "", "", err
			}
		}
		return buf.Bytes(), "application/x-ndjson; charset=utf-8", "jsonl", nil

	default:
		return nil, "", "", fmt.Errorf("%w: export format must be csv or jsonl", domain.ErrInvalidInput)
	}
}
