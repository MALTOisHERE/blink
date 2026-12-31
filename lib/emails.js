'use strict';

// ── Transactional emails (Resend) ────────────────────────────────────────────
// The two emails Blink sends: the recipient's verification code and the
// sender's "it was viewed" notice. Without RESEND_API_KEY neither can be sent.
const { Resend } = require('resend');
const { idFragment } = require('./request-log');
const { version: APP_VERSION } = require('../package.json');

// Emails are read elsewhere, so the logos need this deployment's full address.
const ICONS_URL    = process.env.HOST ? `https://${process.env.HOST}/icons` : null;
const resendClient = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null;
const emailConfigured = resendClient !== null;

function formatExpiry(hours) {
  if (hours < 24) return `${hours} hour${hours === 1 ? '' : 's'}`;
  const days = Math.round(hours / 24);
  return `${days} day${days === 1 ? '' : 's'}`;
}

function viewsSetByLine(viewsAllowed) {
  return viewsAllowed > 1
    ? `The sender set this secret to be viewed up to ${viewsAllowed} times.`
    : 'The sender set this secret to be viewed only once.';
}

// ── Look ──
// The site's light theme (public/css/tokens.css), written out on each element:
// email clients drop stylesheets and custom properties.
const FONT  = "system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const MONO  = "ui-monospace,'SF Mono','Cascadia Code',Consolas,'Courier New',monospace";
const TEXT  = '#111111';
const MUTED = '#68707c';
const GREEN = '#2f9e2a';
const LINE  = 'rgba(0,0,0,.10)';

const small = html => `<p style="margin:0 0 12px;font-size:12px;line-height:1.5;color:${MUTED};">${html}</p>`;

// ── Footer ──
const DIVIDER = `border-top:1px solid ${LINE};`;

// [text, address] pairs in a row, with a thin line between them.
function linkRow(links) {
  return links.map(([text, url], i) => {
    const gap = i === links.length - 1 ? '' : `margin-right:10px;padding-right:10px;border-right:1px solid ${LINE};`;
    return `<a href="${url}" style="display:inline-block;${gap}color:${MUTED};font-weight:600;text-decoration:none;">${text}</a>`;
  }).join('');
}

const GET_BLINK = [
  ['Extension', 'https://chromewebstore.google.com/detail/kllkcgnchmiaopmnaokioeajmdmfccgi'],
  ['CLI', 'https://github.com/MALTOisHERE/blink-cli'],
  ['Self-hosting', 'https://github.com/MALTOisHERE/blink#self-hosting'],
];
// The first three are pages of this deployment, so they need its address.
const ABOUT_BLINK = [
  ...(process.env.HOST ? [['About', `https://${process.env.HOST}/about`], ['Privacy', `https://${process.env.HOST}/privacy`], ['Changelog', `https://${process.env.HOST}/changelog`]] : []),
  ['GitHub', 'https://github.com/MALTOisHERE/blink'],
  ['Donate', 'https://buymeacoffee.com/malto'],
];

// The card both emails are written on, and the small print under it (notes).
// preview is the line an inbox shows after the subject. Without HOST there is no
// address to load the logos from, or to link to, so the name is written instead.
function emailPage({ preview, title, intro, body, notes }) {
  const logo = ICONS_URL
    ? `<img src="${ICONS_URL}/email-logo.png" alt="Blink by MALTO" width="128" height="57" style="display:inline-block;width:128px;height:57px;border:0;">`
    : `<span style="font-size:24px;font-weight:600;color:${TEXT};">Blink</span>`;
  const footerLogo = ICONS_URL
    ? `<img src="${ICONS_URL}/email-logo-grey.png" alt="Blink" width="80" height="35" style="display:block;width:80px;height:35px;margin:0 0 20px;border:0;">`
    : '';
  const site = process.env.HOST
    ? ` &middot; <a href="https://${process.env.HOST}" style="color:${MUTED};text-decoration:none;">${process.env.HOST}</a>`
    : '';
  return `
    <div style="margin:0;padding:0;background:#f5f5f5;">
      <div style="display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all;">${preview} ${'&#8203;'.repeat(20)}</div>
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f5f5;"><tr><td align="center" style="padding:40px 16px;font-family:${FONT};">
        <table role="presentation" width="480" cellpadding="0" cellspacing="0" style="max-width:480px;width:100%;background:#ffffff;border:1px solid ${LINE};border-radius:18px;">
          <tr><td align="center" style="padding:36px 28px 40px;">
            ${logo}
            <h1 style="margin:28px 0 8px;font-size:24px;font-weight:600;line-height:1.2;letter-spacing:-.02em;color:${TEXT};">${title}</h1>
            <p style="margin:0 0 24px;font-size:16px;line-height:1.5;color:${MUTED};">${intro}</p>
            ${body}
          </td></tr>
        </table>
        <table role="presentation" width="480" cellpadding="0" cellspacing="0" style="max-width:480px;width:100%;font-size:12px;line-height:1.5;color:${MUTED};">
          <tr><td style="padding:28px 0 12px;">${footerLogo}${notes.map(small).join('')}</td></tr>
          <tr><td><div style="${DIVIDER}padding:14px 0;">Get Blink: &nbsp;${linkRow(GET_BLINK)}</div></td></tr>
          <tr><td><div style="${DIVIDER}padding:14px 0 0;">${linkRow(ABOUT_BLINK)}</div></td></tr>
          <tr><td style="padding:14px 0 0;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="font-size:12px;line-height:1.5;color:${MUTED};"><tr>
            <td align="left">Blink v${APP_VERSION}${site}</td>
            <td align="right">Made with <span style="color:${GREEN};">&hearts;</span> by <a href="https://github.com/MALTOisHERE" style="color:${MUTED};font-weight:600;text-decoration:none;">MALTO</a></td>
          </tr></table></td></tr>
        </table>
      </td></tr></table>
    </div>
  `;
}

async function sendEmail(to, subject, page) {
  const { error } = await resendClient.emails.send({
    from: process.env.EMAIL_FROM || 'Blink <noreply@malto.icu>',
    to,
    subject,
    html: emailPage(page),
  });
  if (error) throw new Error(error.message);
}

function sendOTPEmail(to, otp, id, viewsAllowed = 1, expiresInHours = 48) {
  // The space after the last digit is evened out on the left.
  const code = `<span style="padding-left:8px;font-family:${MONO};font-size:40px;font-weight:600;line-height:1.2;letter-spacing:8px;color:${TEXT};">${otp}</span>`;
  return sendEmail(to, `${otp} is your Blink verification code`, {
    preview: `Your Blink code: ${otp}. Someone shared a secret with you.`,
    title:   'Your verification code',
    intro:   'Someone shared a secret with you. Enter this code on the Blink page to reveal it.',
    body:    `
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f5f5;border-radius:18px;"><tr><td align="center" style="padding:24px 8px;">${code}</td></tr></table>`,
    notes:   [
      `${viewsSetByLine(viewsAllowed)} It expires in ${formatExpiry(expiresInHours)}.`,
      `The code works once, for the link ending in ...${idFragment(id)}. Didn't ask for it? You can ignore this email.`,
    ],
  });
}

function sendViewNotification(to, viewsLeft, id) {
  const gone = viewsLeft <= 0;
  const pill = gone ? 'Deleted' : `${viewsLeft} view${viewsLeft === 1 ? '' : 's'} left`;
  const look = gone
    ? `border:1px solid ${LINE};background:#f5f5f5;color:${MUTED};`
    : `border:1px solid ${GREEN};background:#effaef;color:${GREEN};`;
  return sendEmail(to, '[Blink - Activity] Your Blink secret was viewed', {
    preview: gone ? 'A secret you shared was viewed and deleted.' : 'A secret you shared was just viewed.',
    title:   'Your secret was viewed',
    intro:   gone
      ? 'It has now been permanently deleted from the server.'
      : `It can be viewed ${viewsLeft} more time${viewsLeft === 1 ? '' : 's'} before it is destroyed.`,
    body:    `
      <span style="display:inline-block;padding:8px 20px;border-radius:999px;font-size:14px;font-weight:600;line-height:1.2;${look}">${pill}</span>`,
    notes:   [`This is about the link ending in ...${idFragment(id)}. You asked for this email when you created it.`],
  });
}

module.exports = { emailConfigured, sendOTPEmail, sendViewNotification };
