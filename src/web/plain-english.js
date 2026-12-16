function describeVerificationStatus(finding) {
  if (finding.verified === true) {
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
export function formatPlainEnglishResults(state) {
  const findings = Array.isArray(state?.findings) ? state.findings : [];
  const exploitFindings = findings.filter(
    (finding) =>
      finding &&
      typeof finding === 'object' &&
      finding.category === 'exploit'
  );

  if (exploitFindings.length === 0) {
    return [
      'No confirmed exploit findings were observed.',
      'Confirmed 0 finding(s); 0 verified reproducible.'
    ].join('\n');
  }

  const lines = exploitFindings.map((finding) => {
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
      finding.verified === true
        ? 'yes (2/2 requests)'
        : finding.verified === false
          ? 'no (2/2 requests)'
          : 'not checked';
    const status = describeVerificationStatus(finding);
    return `- ${title}: ${description} Evidence: ${evidence} Reproducible: ${reproducible}. Status: ${status}.`;
  });

  const confirmedCount = exploitFindings.length;
  const verifiedCount = exploitFindings.filter(
    (finding) => finding.verified === true
  ).length;
  lines.push(
    `Confirmed ${confirmedCount} finding(s); ${verifiedCount} verified reproducible.`
  );
  return lines.join('\n');
}
