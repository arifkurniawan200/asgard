package policy

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

// EvalContext supplies runtime request context for Phase 2 context-aware & Step-Up policy checks.
type EvalContext struct {
	ClientIP      string
	Now           time.Time
	MFAVerifiedAt *time.Time
}

var weekdayNames = map[string]time.Weekday{
	"sun": time.Sunday,
	"mon": time.Monday,
	"tue": time.Tuesday,
	"wed": time.Wednesday,
	"thu": time.Thursday,
	"fri": time.Friday,
	"sat": time.Saturday,
}

// ValidateCIDRs checks that every non-empty entry parses cleanly as a CIDR prefix.
func ValidateCIDRs(cidrs []string) error {
	for _, raw := range cidrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return fmt.Errorf("cidr entry cannot be empty")
		}
		if _, err := netip.ParsePrefix(trimmed); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", trimmed, err)
		}
	}
	return nil
}

// MatchCIDRs reports whether rawIP falls within any configured CIDR prefix.
// An empty allowlist matches all IPs; an invalid or empty client IP fails closed (false).
func MatchCIDRs(cidrs []string, rawIP string) bool {
	if len(cidrs) == 0 {
		return true
	}
	addr, ok := parseClientAddr(rawIP)
	if !ok {
		return false
	}
	for _, raw := range cidrs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		if prefix.Contains(addr) {
			return true
		}
		// If prefix is IPv4-mapped IPv6, also compare unmapped form.
		if prefix.Masked().Addr().Is4In6() {
			unmappedPrefix := netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			if unmappedPrefix.IsValid() && unmappedPrefix.Contains(addr) {
				return true
			}
		}
	}
	return false
}

func parseClientAddr(rawIP string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	// If multiple forwarded IPs sneak through, inspect only the first hop.
	if idx := strings.Index(trimmed, ","); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap(), true
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// ValidateTimeWindow verifies weekday names, HH:MM bounds, and IANA timezone.
func ValidateTimeWindow(tw *domain.TimeWindow) error {
	if tw == nil {
		return nil
	}
	if len(tw.Days) == 0 {
		return fmt.Errorf("time_window.days cannot be empty")
	}
	for _, d := range tw.Days {
		if _, ok := weekdayNames[strings.ToLower(strings.TrimSpace(d))]; !ok {
			return fmt.Errorf("invalid time_window day %q: expected Sun..Sat", d)
		}
	}
	startMin, err := parseHHMM(tw.Start)
	if err != nil {
		return fmt.Errorf("invalid time_window.start %q: %w", tw.Start, err)
	}
	endMin, err := parseHHMM(tw.End)
	if err != nil {
		return fmt.Errorf("invalid time_window.end %q: %w", tw.End, err)
	}
	if startMin == endMin {
		return fmt.Errorf("time_window.start and time_window.end cannot be equal")
	}
	tz := strings.TrimSpace(tw.Timezone)
	if tz != "" {
		if _, err := time.LoadLocation(tz); err != nil {
			return fmt.Errorf("invalid time_window.timezone %q: %w", tz, err)
		}
	}
	return nil
}

// MatchTimeWindow checks if now falls within tw (including overnight ranges such as 22:00-06:00).
func MatchTimeWindow(tw domain.TimeWindow, now time.Time) bool {
	tz := strings.TrimSpace(tw.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return false
	}
	startMin, err := parseHHMM(tw.Start)
	if err != nil {
		return false
	}
	endMin, err := parseHHMM(tw.End)
	if err != nil || startMin == endMin {
		return false
	}

	local := now.In(loc)
	curMin := local.Hour()*60 + local.Minute()

	if startMin < endMin {
		return weekdayAllowed(tw.Days, local.Weekday()) && curMin >= startMin && curMin < endMin
	}

	// Overnight window: [start, 24:00) belongs to today's weekday, [00:00, end) belongs to yesterday's weekday.
	if curMin >= startMin {
		return weekdayAllowed(tw.Days, local.Weekday())
	}
	if curMin < endMin {
		yesterday := (local.Weekday() + 6) % 7
		return weekdayAllowed(tw.Days, yesterday)
	}
	return false
}

func weekdayAllowed(days []string, wd time.Weekday) bool {
	for _, d := range days {
		if target, ok := weekdayNames[strings.ToLower(strings.TrimSpace(d))]; ok && target == wd {
			return true
		}
	}
	return false
}

func parseHHMM(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	parts := strings.Split(trimmed, ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return 0, fmt.Errorf("must be in HH:MM format")
	}
	hh, err := strconv.Atoi(parts[0])
	if err != nil || hh < 0 || hh > 23 {
		return 0, fmt.Errorf("hour must be 00..23")
	}
	mm, err := strconv.Atoi(parts[1])
	if err != nil || mm < 0 || mm > 59 {
		return 0, fmt.Errorf("minute must be 00..59")
	}
	return hh*60 + mm, nil
}
