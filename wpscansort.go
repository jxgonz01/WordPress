package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type ScanResults struct {
	PluginVulnerabilities []string
	ThemeVulnerabilities  []string
	WordPressInfo         []string
	OtherFindings         []string
	GeneralInfo           []string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run wpscan.go <target-url> [options]")
		fmt.Println("Example: go run wpscan.go https://example.com --api-token YOUR_TOKEN")
		os.Exit(1)
	}

	targetURL := os.Args[1]
	additionalArgs := os.Args[2:]

	fmt.Printf("Running WPScan against: %s\n", targetURL)
	fmt.Println("This may take a few minutes...\n")

	// Execute WPScan
	output, err := runWPScan(targetURL, additionalArgs)
	if err != nil {
		fmt.Printf("Error running WPScan: %v\n", err)
		os.Exit(1)
	}

	// Parse the output
	results := parseWPScanOutput(output)

	// Generate sorted report
	report := generateReport(targetURL, results)

	// Save to file
	filename := fmt.Sprintf("wpscan_results_%s.txt", time.Now().Format("20060102_150405"))
	err = os.WriteFile(filename, []byte(report), 0644)
	if err != nil {
		fmt.Printf("Error writing to file: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("✓ Scan complete! Results saved to: %s\n", filename)
	printSummary(results)
}

func runWPScan(url string, args []string) (string, error) {
	cmdArgs := append([]string{"--url", url, "--format", "cli-no-color"}, args...)
	cmd := exec.Command("wpscan", cmdArgs...)

	output, err := cmd.CombinedOutput()
	return string(output), err
}

func parseWPScanOutput(output string) ScanResults {
	results := ScanResults{
		PluginVulnerabilities: []string{},
		ThemeVulnerabilities:  []string{},
		WordPressInfo:         []string{},
		OtherFindings:         []string{},
		GeneralInfo:           []string{},
	}

	scanner := bufio.NewScanner(strings.NewReader(output))
	var currentSection string
	var currentBlock []string
	inVulnSection := false

	pluginPattern := regexp.MustCompile(`(?i)\[!\].*plugin`)
	themePattern := regexp.MustCompile(`(?i)\[!\].*theme`)
	vulnPattern := regexp.MustCompile(`(?i)vulnerabilit(y|ies)|CVE-\d{4}-\d+`)
	wpVersionPattern := regexp.MustCompile(`(?i)WordPress version`)

	for scanner.Scan() {
		line := scanner.Text()
		trimmedLine := strings.TrimSpace(line)

		if trimmedLine == "" {
			if len(currentBlock) > 0 {
				blockText := strings.Join(currentBlock, "\n")
				categorizeBlock(blockText, currentSection, &results)
				currentBlock = []string{}
				inVulnSection = false
			}
			continue
		}

		if pluginPattern.MatchString(trimmedLine) {
			currentSection = "plugin"
			currentBlock = append(currentBlock, line)
			continue
		}

		if themePattern.MatchString(trimmedLine) {
			currentSection = "theme"
			currentBlock = append(currentBlock, line)
			continue
		}

		if wpVersionPattern.MatchString(trimmedLine) {
			currentSection = "wordpress"
			currentBlock = append(currentBlock, line)
			continue
		}

		if vulnPattern.MatchString(trimmedLine) {
			inVulnSection = true
		}

		currentBlock = append(currentBlock, line)
	}

	if len(currentBlock) > 0 {
		blockText := strings.Join(currentBlock, "\n")
		categorizeBlock(blockText, currentSection, &results)
	}

	return results
}

func categorizeBlock(block, section string, results *ScanResults) {
	vulnPattern := regexp.MustCompile(`(?i)vulnerabilit(y|ies)|CVE-\d{4}-\d+`)
	hasVuln := vulnPattern.MatchString(block)

	switch section {
	case "plugin":
		if hasVuln {
			results.PluginVulnerabilities = append(results.PluginVulnerabilities, block)
		} else {
			results.OtherFindings = append(results.OtherFindings, block)
		}
	case "theme":
		if hasVuln {
			results.ThemeVulnerabilities = append(results.ThemeVulnerabilities, block)
		} else {
			results.OtherFindings = append(results.OtherFindings, block)
		}
	case "wordpress":
		results.WordPressInfo = append(results.WordPressInfo, block)
	default:
		if hasVuln {
			results.OtherFindings = append(results.OtherFindings, block)
		} else {
			results.GeneralInfo = append(results.GeneralInfo, block)
		}
	}
}

func generateReport(targetURL string, results ScanResults) string {
	var report strings.Builder

	report.WriteString("=" + strings.Repeat("=", 78) + "=\n")
	report.WriteString("                    WPSCAN VULNERABILITY REPORT\n")
	report.WriteString("=" + strings.Repeat("=", 78) + "=\n\n")
	report.WriteString(fmt.Sprintf("Target: %s\n", targetURL))
	report.WriteString(fmt.Sprintf("Scan Date: %s\n\n", time.Now().Format("2006-01-02 15:04:05")))

	if len(results.PluginVulnerabilities) > 0 {
		report.WriteString(strings.Repeat("=", 80) + "\n")
		report.WriteString("🔴 CRITICAL: PLUGIN VULNERABILITIES DETECTED\n")
		report.WriteString(strings.Repeat("=", 80) + "\n\n")
		for _, vuln := range results.PluginVulnerabilities {
			report.WriteString(vuln + "\n\n")
		}
	}

	if len(results.ThemeVulnerabilities) > 0 {
		report.WriteString(strings.Repeat("=", 80) + "\n")
		report.WriteString("🟠 THEME VULNERABILITIES DETECTED\n")
		report.WriteString(strings.Repeat("=", 80) + "\n\n")
		for _, vuln := range results.ThemeVulnerabilities {
			report.WriteString(vuln + "\n\n")
		}
	}

	if len(results.WordPressInfo) > 0 {
		report.WriteString(strings.Repeat("-", 80) + "\n")
		report.WriteString("📋 WORDPRESS VERSION INFORMATION\n")
		report.WriteString(strings.Repeat("-", 80) + "\n\n")
		for _, info := range results.WordPressInfo {
			report.WriteString(info + "\n\n")
		}
	}

	if len(results.OtherFindings) > 0 {
		report.WriteString(strings.Repeat("-", 80) + "\n")
		report.WriteString("🔍 OTHER FINDINGS\n")
		report.WriteString(strings.Repeat("-", 80) + "\n\n")
		for _, finding := range results.OtherFindings {
			report.WriteString(finding + "\n\n")
		}
	}

	if len(results.GeneralInfo) > 0 {
		report.WriteString(strings.Repeat("-", 80) + "\n")
		report.WriteString("ℹ️  GENERAL INFORMATION\n")
		report.WriteString(strings.Repeat("-", 80) + "\n\n")
		for _, info := range results.GeneralInfo {
			report.WriteString(info + "\n\n")
		}
	}

	report.WriteString(strings.Repeat("=", 80) + "\n")
	report.WriteString("END OF REPORT\n")
	report.WriteString(strings.Repeat("=", 80) + "\n")

	return report.String()
}

func printSummary(results ScanResults) {
	fmt.Println("\n" + strings.Repeat("=", 50))
	fmt.Println("SCAN SUMMARY")
	fmt.Println(strings.Repeat("=", 50))
	fmt.Printf("Plugin Vulnerabilities: %d\n", len(results.PluginVulnerabilities))
	fmt.Printf("Theme Vulnerabilities: %d\n", len(results.ThemeVulnerabilities))
	fmt.Printf("WordPress Info Items: %d\n", len(results.WordPressInfo))
	fmt.Printf("Other Findings: %d\n", len(results.OtherFindings))
	fmt.Printf("General Info Items: %d\n", len(results.GeneralInfo))
	fmt.Println(strings.Repeat("=", 50))

	if len(results.PluginVulnerabilities) > 0 {
		fmt.Println("\n⚠️  WARNING: Plugin vulnerabilities detected! Review the report immediately.")
	}
}
