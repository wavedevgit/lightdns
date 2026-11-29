package blocklist

import (
	"fmt"
	"net"
)

const (
	StevenBlackURL      = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
	StevenBlackAdultURL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts"
	HaGeZiTIFURL        = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif-onlydomains.txt"
)

const (
	sourceBase uint8 = 1 << iota
	sourceAdult
	sourceThreat
	sourceCustom
)

// DefaultURLs returns a fresh slice so callers cannot mutate shared defaults.
func DefaultURLs() []string {
	return []string{StevenBlackURL, StevenBlackAdultURL, HaGeZiTIFURL}
}

type Result struct {
	Domain        string   `json:"domain"`
	Blocked       bool     `json:"blocked"`
	Allowed       bool     `json:"allowed"`
	MatchedDomain string   `json:"matched_domain,omitempty"`
	Category      string   `json:"category"`
	Label         string   `json:"label"`
	Explanation   string   `json:"explanation"`
	Sources       []string `json:"sources"`
}

// ValidateDomain accepts DNS hostnames, not URLs, addresses, ports or wildcards.
func ValidateDomain(name string) (string, error) {
	name = normalize(name)
	if !validDomain(name) || net.ParseIP(name) != nil {
		return "", fmt.Errorf("domain must be a valid DNS hostname, not a URL or IP address")
	}
	return name, nil
}

func sourceForURL(url string) uint8 {
	switch url {
	case StevenBlackURL:
		return sourceBase
	case StevenBlackAdultURL:
		return sourceAdult
	case HaGeZiTIFURL:
		return sourceThreat
	default:
		return sourceCustom
	}
}

func (m *Matcher) Lookup(name string) Result {
	name = normalize(name)
	result := Result{Domain: name, Category: "unlisted", Label: "Uncategorized",
		Explanation: "No blocking rule matched this hostname.", Sources: []string{}}
	for candidate := name; candidate != ""; candidate = parentDomain(candidate) {
		if _, ok := m.allowed[candidate]; ok {
			result.Allowed = true
			result.MatchedDomain = candidate
			result.Category, result.Label = "allowed", "Allowed"
			result.Explanation = "An allow rule takes precedence over blocking at this domain."
			return result
		}
		if _, ok := m.blocked[candidate]; !ok {
			continue
		}
		result.Blocked, result.MatchedDomain = true, candidate
		mask := m.sources[candidate]
		if mask&sourceBase != 0 {
			result.Sources = append(result.Sources, StevenBlackURL)
		}
		if mask&sourceAdult != 0 {
			result.Sources = append(result.Sources, StevenBlackAdultURL)
		}
		if mask&sourceThreat != 0 {
			result.Sources = append(result.Sources, HaGeZiTIFURL)
		}
		switch {
		case mask&sourceThreat != 0:
			result.Category, result.Label = "threat", "Threat intelligence"
			result.Explanation = "Listed in HaGeZi TIF: malware, phishing, scams, or other threats."
		case mask&sourceAdult != 0 && mask&sourceBase == 0 && m.baseLoaded:
			result.Category, result.Label = "adult", "Adult / NSFW"
			result.Explanation = "Listed in StevenBlack's adult variant, but not in the configured base list. This is a source-based category, not a verified content rating."
		case mask&(sourceBase|sourceAdult) != 0:
			result.Category, result.Label = "mixed", "Ads / Tracking / Threats"
			result.Explanation = "StevenBlack's base entries mix advertising, tracking and threats; no more specific category is provided."
		default:
			result.Category, result.Label = "custom", "Custom rule"
			result.Explanation = "Blocked by a custom rule or an uncategorized source."
		}
		return result
	}
	return result
}

func parentDomain(name string) string {
	for i := range name {
		if name[i] == '.' {
			return name[i+1:]
		}
	}
	return ""
}

func (s *Store) Lookup(name string) Result { return s.current.Load().Lookup(name) }
