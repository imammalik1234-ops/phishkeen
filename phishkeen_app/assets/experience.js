'use strict';
// URL format inspection is entirely local. There is deliberately no API call,
// navigation, history mutation, telemetry or browser storage in this module.
const urlForm = document.getElementById('url-form');
if (urlForm) urlForm.addEventListener('submit', event => {
  event.preventDefault();
  const input = document.getElementById('url-input');
  const value = input.value.trim();
  const result = document.getElementById('url-result');
  const title = document.getElementById('url-result-title');
  const message = document.getElementById('url-result-message');
  const entered = document.getElementById('url-entered');
  const host = document.getElementById('url-host');
  result.hidden = false;
  entered.textContent = '';
  host.textContent = 'Not parsed';
  try {
    if (!value || value.length > 4096 || /[\u0000-\u0020\u007f\\]/u.test(value) || !/^https?:\/\//iu.test(value)) throw new Error('format');
    const parsed = new URL(value);
    if (!parsed.hostname || !['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.port === '0') throw new Error('format');
    title.textContent = 'Format recognized. Threat assessment not performed.';
    message.textContent = 'The browser can parse this address. No analysis service is connected, and the destination has not been opened.';
    entered.textContent = value.replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f]/gu, character => '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'));
    host.textContent = parsed.hostname;
    result.classList.remove('invalid');
  } catch (_) {
    title.textContent = 'Use a complete HTTP or HTTPS address.';
    message.textContent = 'Remove spaces, control characters, backslashes and embedded credentials. No address has been opened or submitted.';
    result.classList.add('invalid');
  }
  title.tabIndex = -1;
  title.focus();
});
