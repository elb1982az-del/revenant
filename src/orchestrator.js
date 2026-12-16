import readline from 'node:readline';

export const APPROVAL_PROMPT = 'Approve this plan? [y/N] ';

export function isApproved(answer) {
  if (typeof answer !== 'string') {
    return false;
  }
  const normalized = answer.trim().toLowerCase();
  return normalized === 'y' || normalized === 'yes';
}

/**
 * Pause for exactly one approval prompt and resolve to:
 *   true  - explicit approval
 *   false - denied answer
 *   null  - stdin closed/EOF before an answer
 */
export function askForApproval({ stdin, stdout }) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({
      input: stdin,
      output: stdout,
      terminal: Boolean(stdin.isTTY && stdout.isTTY)
    });

    let settled = false;

    const finish = (value) => {
      if (settled) {
        return;
      }
      settled = true;
      rl.close();
      if (typeof stdin.pause === 'function') {
        stdin.pause();
      }
      resolve(value);
    };

    rl.once('line', (line) => {
      finish(isApproved(line) ? true : false);
    });

    rl.once('close', () => {
      finish(null);
    });

    rl.once('error', () => {
      finish(null);
    });

    stdout.write(APPROVAL_PROMPT);
  });
}

export function outcomeMessage(decision) {
  if (decision === true) {
    return 'Approved. Starting the parallel dispatcher.';
  }
  if (decision === false) {
    return 'Plan not approved. No requests were sent.';
  }
  return 'Aborted: input closed before approval (EOF). Plan not approved; no requests were sent.';
}
