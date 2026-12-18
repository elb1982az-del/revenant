import readline from 'node:readline';

export const APPROVAL_PROMPT = 'Approve this plan? [y/N] ';
export const SAVE_RUN_PROMPT = 'Save this run? [y/N] ';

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

/**
 * Sequential y/N prompt reader for one CLI run. It buffers lines so a piped
 * input such as "y\ny\n" can answer both the approval gate and the end-of-run
 * save prompt without losing the second line.
 */
export function createPromptReader({ stdin, stdout }) {
  const buffered = [];
  let waiter = null;
  let ended = Boolean(stdin.readableEnded);
  let chunkBuffer = '';

  const resolveWaiter = (value) => {
    if (!waiter) return false;
    const current = waiter;
    waiter = null;
    current.resolve(value);
    return true;
  };

  const emitLine = (line) => {
    if (waiter) {
      const current = waiter;
      waiter = null;
      current.resolve(line);
      return;
    }
    buffered.push(line);
  };

  const onData = (chunk) => {
    chunkBuffer += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
    let newlineIndex = chunkBuffer.indexOf('\n');
    while (newlineIndex !== -1) {
      let line = chunkBuffer.slice(0, newlineIndex);
      chunkBuffer = chunkBuffer.slice(newlineIndex + 1);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      emitLine(line);
      newlineIndex = chunkBuffer.indexOf('\n');
    }
  };

  const onEnd = () => {
    ended = true;
    if (chunkBuffer.length > 0) {
      emitLine(chunkBuffer.replace(/\r$/, ''));
      chunkBuffer = '';
    }
    resolveWaiter(null);
  };

  const onError = () => {
    ended = true;
    resolveWaiter(null);
  };

  if (typeof stdin.on === 'function') {
    stdin.on('data', onData);
    stdin.on('end', onEnd);
    stdin.on('error', onError);
  }
  if (typeof stdin.resume === 'function') {
    stdin.resume();
  }

  return {
    ask(prompt, predicate = isApproved) {
      stdout.write(prompt);
      return new Promise((resolve) => {
        if (buffered.length > 0) {
          const line = buffered.shift();
          resolve(predicate(line));
          return;
        }
        if (ended) {
          resolve(null);
          return;
        }
        waiter = {
          resolve: (line) => resolve(line === null ? null : predicate(line))
        };
      });
    },
    close() {
      if (typeof stdin.removeListener === 'function') {
        stdin.removeListener('data', onData);
        stdin.removeListener('end', onEnd);
        stdin.removeListener('error', onError);
      }
      if (typeof stdin.pause === 'function') {
        stdin.pause();
      }
      waiter = null;
    }
  };
}
