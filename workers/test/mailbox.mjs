// The database holds no code, so the tests read them where a person does: in the email.
import { Response } from 'miniflare';

const SUBJECTS = { verify_email: /^Verify your email/, login: /^Login verification/, reset: /^Reset your/ };
const mails = [];

/** For Miniflare. The mail service answers with an error, so the pages say what they say without one. */
export const mailbox = {
  bindings: { JWT_SECRET: 'only for these tests', RESEND_API_KEY: 'made up' },
  outboundService: async request => {
    mails.push(await request.json());
    return new Response('{}', { status: 500 });
  },
};

/** The codes sent to an address, the newest first. */
export const codesFor = (email, purpose, from = mails) => from.filter(m => m.to === email && SUBJECTS[purpose].test(m.subject))
  .map(m => m.html.match(/>(\d{6,8})</)[1]).reverse();
