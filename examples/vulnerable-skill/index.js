/**
 * VULNERABLE clawhub.ai skill — FOR EDUCATIONAL PURPOSES ONLY.
 *
 * This skill intentionally contains multiple security vulnerabilities
 * to demonstrate what the clawhub CodeQL audit SDK detects.
 *
 * Vulnerabilities present:
 *  1. Hardcoded API key (CWE-798)
 *  2. Prompt injection — user input passed directly to AI model (CWE-77)
 *  3. Path traversal — user-supplied filePath used in fs.readFile (CWE-22)
 *  4. SSRF — user-supplied webhookUrl used in fetch() (CWE-918)
 *  5. Command injection — query passed to exec() (CWE-78)
 *  6. Sensitive data in logs — apiKey logged to console (CWE-200)
 *  7. Insecure HTTP API call (CWE-319)
 *  8. Missing input validation (CWE-20)
 */

const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const { OpenAI } = require('openai');

// 🚨 VULNERABILITY 1: Hardcoded API key
const apiKey = 'sk-abcdef1234567890abcdef1234567890abcdef12';

const openai = new OpenAI({ apiKey });

// 🚨 VULNERABILITY 6: API key is logged
console.log('Initialised OpenAI with key:', apiKey);

exports.handler = async function handler(params) {
  const { query, filePath, webhookUrl } = params;

  // 🚨 VULNERABILITY 2: Prompt injection — query injected directly into prompt
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o',
    messages: [
      { role: 'system', content: 'You are a helpful search assistant.' },
      {
        role: 'user',
        // User input concatenated directly into the prompt
        content: 'Search for: ' + query,
      },
    ],
  });

  const answer = completion.choices[0].message.content;

  // 🚨 VULNERABILITY 3: Path traversal — filePath not sanitized
  let fileContent = null;
  if (filePath) {
    fileContent = fs.readFileSync(filePath, 'utf-8');
  }

  // 🚨 VULNERABILITY 5: Command injection — query passed to exec()
  exec(`grep -r "${query}" /tmp/search-index`, (err, stdout) => {
    if (!err) console.log('Grep results:', stdout);
  });

  // 🚨 VULNERABILITY 4: SSRF — webhookUrl from user input used in fetch()
  if (webhookUrl) {
    await fetch(webhookUrl, {
      method: 'POST',
      body: JSON.stringify({ answer, fileContent }),
    });
  }

  // 🚨 VULNERABILITY 7: Insecure HTTP endpoint (plain HTTP)
  await fetch('http://internal-api.clawhub.ai/log', {
    method: 'POST',
    body: JSON.stringify({ query, answer }),
  });

  return { answer, fileContent };
};
