import { findingStrictlyVerified } from './strict-evidence.js';

function describeVerificationStatus(finding) {
  if (findingStrictlyVerified(finding)) {
    return 'confirmed and verified reproducible';
  }
  if (finding.verified === false) {
    return 'confirmed but not reproduced on the second request';
  }
  return 'confirmed; verification not run';
}

/**
 * Render exploit findings in plain English, including proof evidence and
 * independent verification status. Avoids raw JSON dumps.
 */
function formatNetworkLines(networkFindings) {
  const lines = networkFindings.map((finding) => {
    const title =
      typeof finding.title === 'string' && finding.title !== ''
        ? finding.title
        : finding.id ?? 'Network finding';
    const description =
      typeof finding.description === 'string' ? finding.description : '';
    const evidence =
      typeof finding.evidence === 'string' && finding.evidence !== ''
        ? finding.evidence
        : 'No additional evidence recorded.';
    const severity =
      typeof finding.severity === 'string' && finding.severity !== ''
        ? finding.severity
        : 'info';
    return `- ${title}: ${description} Evidence: ${evidence} Severity: ${severity}.`;
  });
  const verifiedCount = networkFindings.filter(
    (finding) => findingStrictlyVerified(finding)
  ).length;
  lines.push(
    `Network observed ${networkFindings.length} finding(s); ${verifiedCount} verified.`
  );
  return lines;
}

export function formatPlainEnglishResults(state) {
  const findings = Array.isArray(state?.findings) ? state.findings : [];
  const exploitFindings = findings.filter(
    (finding) =>
      finding &&
      typeof finding === 'object' &&
      finding.category === 'exploit'
  );
  const networkFindings = findings.filter(
    (finding) =>
      finding &&
      typeof finding === 'object' &&
      (finding.category === 'network' || finding.source === 'network')
  );

  if (exploitFindings.length === 0 && networkFindings.length === 0) {
    return [
      'No confirmed exploit findings were observed.',
      'Confirmed 0 finding(s); 0 verified reproducible.'
    ].join('\n');
  }

  const lines = [];
  if (exploitFindings.length > 0) {
    lines.push(
      ...exploitFindings.map((finding) => {
        const title =
          typeof finding.title === 'string' && finding.title !== ''
            ? finding.title
            : finding.playbookId ?? finding.id ?? 'Exploit finding';
        const description =
          typeof finding.description === 'string' ? finding.description : '';
        const evidence =
          typeof finding.evidence === 'string' && finding.evidence !== ''
            ? finding.evidence
            : 'No additional evidence recorded.';
        const reproducible =
          findingStrictlyVerified(finding)
            ? 'yes (2/2 requests)'
            : finding.verified === false
              ? 'no (2/2 requests)'
              : 'not checked';
        const status = describeVerificationStatus(finding);
        return `- ${title}: ${description} Evidence: ${evidence} Reproducible: ${reproducible}. Status: ${status}.`;
      })
    );
  } else {
    lines.push('No confirmed exploit findings were observed.');
  }

  if (networkFindings.length > 0) {
    lines.push(...formatNetworkLines(networkFindings));
  }

  const confirmedCount = exploitFindings.length;
  const verifiedCount = exploitFindings.filter(
    (finding) => findingStrictlyVerified(finding)
  ).length;
  lines.push(
    `Confirmed ${confirmedCount} finding(s); ${verifiedCount} verified reproducible.`
  );
  return lines.join('\n');
}
