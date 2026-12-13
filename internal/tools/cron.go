package tools

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CronRun represents a single scheduled execution timestamp.
type CronRun struct {
	UTC      string `json:"utc"`
	Local    string `json:"local"`
	Relative string `json:"relative"`
}

// CronResult contains the normalized expression, English description, and upcoming run times.
type CronResult struct {
	Expression  string    `json:"expression"`
	Normalized  string    `json:"normalized"`
	Description string    `json:"description"`
	NextRuns    []CronRun `json:"next_runs"`
}

var cronMacros = map[string]string{
	"@yearly":   "0 0 1 1 *",
	"@annually": "0 0 1 1 *",
	"@monthly":  "0 0 1 * *",
	"@weekly":   "0 0 * * 0",
	"@daily":    "0 0 * * *",
	"@midnight": "0 0 * * *",
	"@hourly":   "0 * * * *",
}

var monthAliases = map[string]int{
	"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4,
	"MAY": 5, "JUN": 6, "JUL": 7, "AUG": 8,
	"SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}

var dowAliases = map[string]int{
	"SUN": 0, "MON": 1, "TUE": 2, "WED": 3,
	"THU": 4, "FRI": 5, "SAT": 6,
}

var monthFullNames = []string{
	"", "January", "February", "March", "April", "May", "June",
	"July", "August", "September", "October", "November", "December",
}

var dowFullNames = []string{
	"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
}

type cronField struct {
	raw        string
	normalized string
	wildcard   bool
	allowed    map[int]bool
	values     []int
}

// ExplainCron parses a 5-field cron expression or macro, produces a human-readable
// English description, and computes the next count execution times in tz relative to now.
func ExplainCron(expr string, count int, tz string, now time.Time) (*CronResult, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil, errors.New("cron: expression is empty")
	}

	if count <= 0 {
		count = 10
	} else if count > 50 {
		count = 50
	}

	tzName := strings.TrimSpace(tz)
	if tzName == "" {
		tzName = "UTC"
	}
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return nil, fmt.Errorf("cron: invalid timezone %q: %w", tz, err)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}

	expanded := trimmed
	if strings.HasPrefix(trimmed, "@") {
		macro, ok := cronMacros[strings.ToLower(trimmed)]
		if !ok {
			return nil, fmt.Errorf("cron: unknown macro %q", trimmed)
		}
		expanded = macro
	}

	fields := strings.Fields(expanded)
	if len(fields) != 5 {
		return nil, fmt.Errorf("cron: expected 5 fields (minute hour dom month dow), got %d in %q", len(fields), trimmed)
	}

	minF, err := parseCronField(fields[0], 0, 59, nil, false)
	if err != nil {
		return nil, fmt.Errorf("cron: invalid minute field %q: %w", fields[0], err)
	}
	hourF, err := parseCronField(fields[1], 0, 23, nil, false)
	if err != nil {
		return nil, fmt.Errorf("cron: invalid hour field %q: %w", fields[1], err)
	}
	domF, err := parseCronField(fields[2], 1, 31, nil, false)
	if err != nil {
		return nil, fmt.Errorf("cron: invalid day-of-month field %q: %w", fields[2], err)
	}
	monthF, err := parseCronField(fields[3], 1, 12, monthAliases, false)
	if err != nil {
		return nil, fmt.Errorf("cron: invalid month field %q: %w", fields[3], err)
	}
	dowF, err := parseCronField(fields[4], 0, 7, dowAliases, true)
	if err != nil {
		return nil, fmt.Errorf("cron: invalid day-of-week field %q: %w", fields[4], err)
	}

	normalized := strings.Join([]string{
		minF.normalized,
		hourF.normalized,
		domF.normalized,
		monthF.normalized,
		dowF.normalized,
	}, " ")

	runs, err := computeNextRuns(minF, hourF, domF, monthF, dowF, count, loc, now)
	if err != nil {
		return nil, err
	}

	return &CronResult{
		Expression:  trimmed,
		Normalized:  normalized,
		Description: describeCron(minF, hourF, domF, monthF, dowF),
		NextRuns:    runs,
	}, nil
}

func parseCronField(raw string, minVal, maxVal int, aliases map[string]int, isDOW bool) (*cronField, error) {
	if raw == "" {
		return nil, errors.New("field is empty")
	}

	if raw == "*" {
		allowed := make(map[int]bool, maxVal-minVal+1)
		var vals []int
		for v := minVal; v <= maxVal; v++ {
			nv := v
			if isDOW && nv == 7 {
				nv = 0
			}
			if !allowed[nv] {
				allowed[nv] = true
				vals = append(vals, nv)
			}
		}
		sort.Ints(vals)
		return &cronField{
			raw:        raw,
			normalized: "*",
			wildcard:   true,
			allowed:    allowed,
			values:     vals,
		}, nil
	}

	parts := strings.Split(raw, ",")
	allowed := make(map[int]bool)
	normParts := make([]string, 0, len(parts))

	for _, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("empty list element in %q", raw)
		}

		step := 1
		rangeExpr := part
		if strings.Contains(part, "/") {
			slashParts := strings.Split(part, "/")
			if len(slashParts) != 2 || slashParts[0] == "" || slashParts[1] == "" {
				return nil, fmt.Errorf("invalid step syntax %q", part)
			}
			rangeExpr = slashParts[0]
			s, err := strconv.Atoi(slashParts[1])
			if err != nil || s <= 0 {
				return nil, fmt.Errorf("invalid step value %q (must be a positive integer)", slashParts[1])
			}
			step = s
		}

		var start, end int
		var normRange string

		if rangeExpr == "*" {
			start = minVal
			end = maxVal
			if isDOW {
				// 0..6 for wildcard step so */2 = 0,2,4,6
				end = 6
			}
			normRange = "*"
		} else if strings.Contains(rangeExpr, "-") {
			dashParts := strings.Split(rangeExpr, "-")
			if len(dashParts) != 2 || dashParts[0] == "" || dashParts[1] == "" {
				return nil, fmt.Errorf("invalid range %q", rangeExpr)
			}
			sVal, err := parseCronAtom(dashParts[0], minVal, maxVal, aliases)
			if err != nil {
				return nil, err
			}
			eVal, err := parseCronAtom(dashParts[1], minVal, maxVal, aliases)
			if err != nil {
				return nil, err
			}
			// Handle FRI-SUN / SAT-SUN / MON-SUN where SUN=0 is used as end of week (7).
			if isDOW && strings.EqualFold(dashParts[1], "SUN") && sVal > 0 && eVal == 0 {
				eVal = 7
			}
			if sVal > eVal {
				return nil, fmt.Errorf("range start %d exceeds end %d in %q", sVal, eVal, part)
			}
			start, end = sVal, eVal
			normRange = fmt.Sprintf("%d-%d", start, end)
		} else {
			v, err := parseCronAtom(rangeExpr, minVal, maxVal, aliases)
			if err != nil {
				return nil, err
			}
			if isDOW && v == 7 {
				v = 0
			}
			start = v
			if step > 1 && strings.Contains(part, "/") {
				end = maxVal
				if isDOW {
					end = 6
				}
			} else {
				end = v
			}
			normRange = strconv.Itoa(v)
		}

		if step > 1 {
			normParts = append(normParts, fmt.Sprintf("%s/%d", normRange, step))
		} else {
			normParts = append(normParts, normRange)
		}

		for v := start; v <= end; v += step {
			nv := v
			if isDOW && nv == 7 {
				nv = 0
			}
			allowed[nv] = true
		}
	}

	vals := make([]int, 0, len(allowed))
	for v := range allowed {
		vals = append(vals, v)
	}
	sort.Ints(vals)

	return &cronField{
		raw:        raw,
		normalized: strings.Join(normParts, ","),
		wildcard:   false,
		allowed:    allowed,
		values:     vals,
	}, nil
}

func parseCronAtom(token string, minVal, maxVal int, aliases map[string]int) (int, error) {
	if aliases != nil {
		if val, ok := aliases[strings.ToUpper(token)]; ok {
			return val, nil
		}
	}
	v, err := strconv.Atoi(token)
	if err != nil {
		return 0, fmt.Errorf("invalid token %q", token)
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %d out of range [%d, %d]", v, minVal, maxVal)
	}
	return v, nil
}

func cronDayMatches(domF, dowF *cronField, day, weekday int) bool {
	if domF.wildcard && dowF.wildcard {
		return true
	}
	if domF.wildcard {
		return dowF.allowed[weekday]
	}
	if dowF.wildcard {
		return domF.allowed[day]
	}
	// Standard Vixie cron: when both DOM and DOW are restricted, either match triggers.
	return domF.allowed[day] || dowF.allowed[weekday]
}

func computeNextRuns(minF, hourF, domF, monthF, dowF *cronField, count int, loc *time.Location, now time.Time) ([]CronRun, error) {
	cur := now.In(loc).Truncate(time.Minute).Add(time.Minute)
	horizon := cur.AddDate(40, 0, 0)

	runs := make([]CronRun, 0, count)
	for len(runs) < count && cur.Before(horizon) {
		if !monthF.allowed[int(cur.Month())] {
			cur = time.Date(cur.Year(), cur.Month()+1, 1, 0, 0, 0, 0, loc)
			continue
		}
		if !cronDayMatches(domF, dowF, cur.Day(), int(cur.Weekday())) {
			cur = time.Date(cur.Year(), cur.Month(), cur.Day()+1, 0, 0, 0, 0, loc)
			continue
		}
		if !hourF.allowed[cur.Hour()] {
			cur = cur.Add(time.Duration(60-cur.Minute()) * time.Minute)
			continue
		}
		if !minF.allowed[cur.Minute()] {
			cur = cur.Add(time.Minute)
			continue
		}

		runs = append(runs, CronRun{
			UTC:      cur.UTC().Format(time.RFC3339),
			Local:    cur.In(loc).Format(time.RFC3339),
			Relative: "in " + formatHumanDuration(cur.Sub(now)),
		})
		cur = cur.Add(time.Minute)
	}

	if len(runs) == 0 {
		return nil, errors.New("cron: schedule produces no valid run dates (e.g. impossible calendar date)")
	}

	return runs, nil
}

func describeCron(minF, hourF, domF, monthF, dowF *cronField) string {
	timePart := describeTimePart(minF, hourF)

	var qualifiers []string
	switch {
	case domF.wildcard && dowF.wildcard:
		// If timePart is an exact clock time ("At ..."), clarify daily cadence unless month-qualified.
		if strings.HasPrefix(timePart, "At ") && monthF.wildcard {
			timePart = "Every day a" + timePart[1:]
		} else if strings.HasPrefix(timePart, "At ") && !monthF.wildcard {
			qualifiers = append(qualifiers, "every day")
		}
	case !domF.wildcard && dowF.wildcard:
		qualifiers = append(qualifiers, describeDOM(domF))
	case domF.wildcard && !dowF.wildcard:
		qualifiers = append(qualifiers, describeDOW(dowF))
	default:
		// Both restricted -> Vixie OR semantics.
		qualifiers = append(qualifiers, describeDOM(domF)+", or "+describeDOW(dowF))
	}

	if !monthF.wildcard {
		qualifiers = append(qualifiers, describeMonths(monthF))
	}

	if len(qualifiers) == 0 {
		return timePart
	}
	return timePart + ", " + strings.Join(qualifiers, ", ")
}

func describeTimePart(minF, hourF *cronField) string {
	minStep, minHasStep := parseWildcardStep(minF.normalized)
	hourStep, hourHasStep := parseWildcardStep(hourF.normalized)

	if minF.wildcard && hourF.wildcard {
		return "Every minute"
	}
	if minHasStep && hourF.wildcard {
		return fmt.Sprintf("Every %d minutes", minStep)
	}
	if minF.wildcard && hourHasStep {
		return fmt.Sprintf("Every minute, every %d hours", hourStep)
	}
	if len(minF.values) == 1 && minF.values[0] == 0 && hourF.wildcard {
		return "Every hour"
	}
	if len(minF.values) == 1 && minF.values[0] == 0 && hourHasStep {
		return fmt.Sprintf("Every %d hours", hourStep)
	}
	if !minF.wildcard && !minHasStep && hourF.wildcard {
		if minStart, minEnd, ok := parseSimpleRange(minF.normalized); ok {
			return fmt.Sprintf("Minutes %d through %d past every hour", minStart, minEnd)
		}
		return fmt.Sprintf("Every hour, at %s", formatMinuteList(minF.values))
	}
	if !minF.wildcard && !minHasStep && hourHasStep {
		return fmt.Sprintf("Every %d hours, at %s", hourStep, formatMinuteList(minF.values))
	}

	if hStart, hEnd, ok := parseSimpleRange(hourF.normalized); ok && !strings.Contains(hourF.normalized, ",") {
		if minF.wildcard {
			return fmt.Sprintf("Every minute, between %02d:00 and %02d:59", hStart, hEnd)
		}
		if minHasStep {
			return fmt.Sprintf("Every %d minutes, between %02d:00 and %02d:59", minStep, hStart, hEnd)
		}
	}

	if minF.wildcard && len(hourF.values) == 1 {
		return fmt.Sprintf("Every minute during %02d:00–%02d:59", hourF.values[0], hourF.values[0])
	}
	if minHasStep && len(hourF.values) == 1 {
		return fmt.Sprintf("Every %d minutes during %02d:00–%02d:59", minStep, hourF.values[0], hourF.values[0])
	}

	if len(minF.values)*len(hourF.values) <= 6 && !minF.wildcard && !hourF.wildcard && !minHasStep && !hourHasStep {
		var times []string
		for _, h := range hourF.values {
			for _, m := range minF.values {
				times = append(times, fmt.Sprintf("%02d:%02d", h, m))
			}
		}
		return "At " + joinEnglishList(times)
	}

	return fmt.Sprintf("At %s, %s", describeMinutesGeneric(minF), describeHoursGeneric(hourF))
}

func describeMinutesGeneric(f *cronField) string {
	if f.wildcard {
		return "every minute"
	}
	if step, ok := parseWildcardStep(f.normalized); ok {
		return fmt.Sprintf("every %d minutes", step)
	}
	return formatMinuteList(f.values)
}

func describeHoursGeneric(f *cronField) string {
	if f.wildcard {
		return "every hour"
	}
	if step, ok := parseWildcardStep(f.normalized); ok {
		return fmt.Sprintf("every %d hours", step)
	}
	if start, end, ok := parseSimpleRange(f.normalized); ok && !strings.Contains(f.normalized, ",") {
		return fmt.Sprintf("between %02d:00 and %02d:59", start, end)
	}
	strs := make([]string, len(f.values))
	for i, h := range f.values {
		strs[i] = fmt.Sprintf("%02d:00", h)
	}
	return "during hours " + joinEnglishList(strs)
}

func formatMinuteList(mins []int) string {
	if len(mins) == 1 {
		return fmt.Sprintf("minute %d", mins[0])
	}
	strs := make([]string, len(mins))
	for i, m := range mins {
		strs[i] = strconv.Itoa(m)
	}
	return "minutes " + joinEnglishList(strs)
}

func describeDOM(f *cronField) string {
	if step, ok := parseWildcardStep(f.normalized); ok {
		return fmt.Sprintf("every %d days", step)
	}
	if start, end, ok := parseSimpleRange(f.normalized); ok && !strings.Contains(f.normalized, ",") {
		return fmt.Sprintf("on days %d through %d of the month", start, end)
	}
	if len(f.values) == 1 {
		return fmt.Sprintf("on day %d of the month", f.values[0])
	}
	strs := make([]string, len(f.values))
	for i, d := range f.values {
		strs[i] = strconv.Itoa(d)
	}
	return "on days " + joinEnglishList(strs) + " of the month"
}

func describeDOW(f *cronField) string {
	if start, end, ok := parseSimpleRange(f.normalized); ok && !strings.Contains(f.normalized, ",") {
		if end == 7 {
			end = 0
		}
		return fmt.Sprintf("%s through %s", dowFullNames[start], dowFullNames[end])
	}
	if len(f.values) == 1 {
		return "only on " + dowFullNames[f.values[0]]
	}
	names := make([]string, len(f.values))
	for i, d := range f.values {
		names[i] = dowFullNames[d]
	}
	return "on " + joinEnglishList(names)
}

func describeMonths(f *cronField) string {
	if step, ok := parseWildcardStep(f.normalized); ok {
		return fmt.Sprintf("every %d months", step)
	}
	if start, end, ok := parseSimpleRange(f.normalized); ok && !strings.Contains(f.normalized, ",") {
		return fmt.Sprintf("in %s through %s", monthFullNames[start], monthFullNames[end])
	}
	if len(f.values) == 1 {
		return "only in " + monthFullNames[f.values[0]]
	}
	names := make([]string, len(f.values))
	for i, m := range f.values {
		names[i] = monthFullNames[m]
	}
	return "in " + joinEnglishList(names)
}

func parseWildcardStep(norm string) (int, bool) {
	if !strings.HasPrefix(norm, "*/") {
		return 0, false
	}
	n, err := strconv.Atoi(norm[2:])
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseSimpleRange(norm string) (int, int, bool) {
	if strings.Contains(norm, "/") || strings.Contains(norm, ",") {
		return 0, 0, false
	}
	parts := strings.Split(norm, "-")
	if len(parts) != 2 {
		return 0, 0, false
	}
	a, err1 := strconv.Atoi(parts[0])
	b, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return a, b, true
}

func joinEnglishList(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	case 2:
		return items[0] + " and " + items[1]
	default:
		return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
	}
}
