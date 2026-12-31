/**
 * curator-admin
 * ------------------------------------------------------------
 * Privileged actions for Curator advisors:
 *   POST /invite-client    — convert a lead into a Curator client + send branded invite email
 *   POST /attach-login     — give an existing (portal-less) client a login + send set-password email
 *   POST /update-client-email — change a client's email (and their auth login if they have one)
 *   POST /invite-advisor   — (super_admin only) create an advisor account + send set-password email
 *   POST /update-lead      — update lead status/notes (alternative to direct Supabase)
 *   POST /notify-advisor   — internal: DB calls this on new client message/upload
 *   GET  /health           — liveness check
 *   GET  /debug            — shows which secrets are set (booleans) + portal_url/from_email
 *
 * Auth: every privileged call must include the advisor's Supabase
 * JWT in the Authorization header. We verify the JWT by calling
 * Supabase's /auth/v1/user endpoint, then check curator_advisor_profiles.
 *
 * Secrets (set via Cloudflare dashboard — values live there, not here):
 *   SUPABASE_URL                 https://rvxpbqlwgutfgffuycmu.supabase.co   (Onewindow project)
 *   SUPABASE_SERVICE_ROLE_KEY    service_role key (kept private, used to act as admin)
 *   SUPABASE_ANON_KEY            anon key (used for JWT verification of incoming requests)
 *   RESEND_API_KEY               Resend API key
 *   FROM_EMAIL                   e.g. "Curator <hello@accnimby.com>"
 *   NOTIFY_SECRET                bearer secret the DB uses to call /notify-advisor
 *   CALENDLY_URL                 kickoff-call booking link (no longer used in invite email)
 *   PORTAL_URL                   full URL, e.g. https://onewindow.info/curator-portal.html
 *                                (must also be in Supabase Auth → URL Configuration → Redirect URLs)
 * ------------------------------------------------------------
 */

const ALLOWED_ORIGINS = [
  'https://accnimby.com',
  'https://www.accnimby.com',
  'https://onewindow.info',
  'https://www.onewindow.info',
];

const corsHeaders = (origin) => {
  const allow = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    'Access-Control-Allow-Origin': allow,
    'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
};

const json = (body, status, origin) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(origin) },
  });

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ─── Verify caller's JWT and confirm they're an active advisor ───
async function verifyAdvisor(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) {
    return { error: 'Missing Authorization header', status: 401 };
  }
  const token = auth.slice(7);

  const userRes = await fetch(`${env.SUPABASE_URL}/auth/v1/user`, {
    headers: {
      'Authorization': `Bearer ${token}`,
      'apikey': env.SUPABASE_ANON_KEY,
    },
  });
  if (!userRes.ok) {
    return { error: 'Invalid token', status: 401 };
  }
  const user = await userRes.json();
  if (!user || !user.id) {
    return { error: 'No user', status: 401 };
  }

  const profRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_advisor_profiles?user_id=eq.${user.id}&is_active=eq.true&select=user_id,role,full_name`,
    {
      headers: {
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
    }
  );
  if (!profRes.ok) {
    return { error: 'Profile lookup failed', status: 500 };
  }
  const rows = await profRes.json();
  if (!rows || rows.length === 0) {
    return { error: 'Not an advisor', status: 403 };
  }

  return { user, advisor: rows[0] };
}

// ─── Supabase admin: invite user by email (creates auth user if needed) ───
async function createOrFindAuthUser(env, email, fullName) {
  const createRes = await fetch(`${env.SUPABASE_URL}/auth/v1/admin/users`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
      'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    },
    body: JSON.stringify({
      email,
      email_confirm: true,
      user_metadata: { full_name: fullName || '' },
    }),
  });

  if (createRes.ok) {
    const created = await createRes.json();
    return { user: created, isNew: true };
  }

  const errText = await createRes.text();
  let errBody = {};
  try { errBody = JSON.parse(errText); } catch { /* not JSON */ }

  const isEmailExists =
    createRes.status === 422 &&
    (errBody.error_code === 'email_exists' ||
     errBody.code === 'email_exists' ||
     (errBody.msg && /already.*registered/i.test(errBody.msg)));

  if (!isEmailExists) {
    throw new Error(`auth.admin.create failed (${createRes.status}): ${errText}`);
  }

  const target = email.toLowerCase();
  for (let page = 1; page <= 20; page++) {
    const listRes = await fetch(
      `${env.SUPABASE_URL}/auth/v1/admin/users?page=${page}&per_page=200`,
      {
        headers: {
          'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
          'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        },
      }
    );
    if (!listRes.ok) {
      throw new Error(`admin list users failed (${listRes.status}): ${await listRes.text()}`);
    }
    const listed = await listRes.json();
    const users = Array.isArray(listed.users) ? listed.users : (Array.isArray(listed) ? listed : []);
    if (users.length === 0) break;

    const match = users.find(u => (u.email || '').toLowerCase() === target);
    if (match) {
      return { user: match, isNew: false };
    }
    if (users.length < 200) break;
  }

  throw new Error(`User reported to exist but could not be located by email`);
}

async function generatePasswordSetLink(env, email) {
  const res = await fetch(`${env.SUPABASE_URL}/auth/v1/admin/generate_link`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
      'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    },
    body: JSON.stringify({
      type: 'recovery',
      email,
      redirect_to: env.PORTAL_URL,
    }),
  });
  if (!res.ok) {
    const t = await res.text();
    throw new Error(`generate_link failed (${res.status}): ${t}`);
  }
  const data = await res.json();
  const link =
    (data.properties && data.properties.action_link) ||
    data.action_link ||
    (data.data && data.data.action_link);
  if (!link) throw new Error('generate_link returned no action_link');
  return link;
}

async function upsertClientForUser(env, user, lead, status) {
  const checkRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_clients?user_id=eq.${user.id}&select=id`,
    {
      headers: {
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
    }
  );
  const existing = await checkRes.json();
  if (existing && existing.length > 0) {
    return existing[0].id;
  }

  const body = {
    user_id: user.id,
    full_name: lead.name || (user.user_metadata && user.user_metadata.full_name) || '',
    email: lead.email,
    phone: lead.phone || null,
    business_type: lead.business_type || null,
    business_name: lead.business_name || null,
    assigned_advisor_id: lead.assigned_advisor_id || null,
    status: status || 'active',
    onboarding_complete: false,
  };
  const insRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_clients`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        'Prefer': 'return=representation',
      },
      body: JSON.stringify(body),
    }
  );
  if (!insRes.ok) {
    const t = await insRes.text();
    throw new Error(`client insert failed (${insRes.status}): ${t}`);
  }
  const rows = await insRes.json();
  return rows[0].id;
}

async function markLeadConverted(env, leadId, clientId) {
  const res = await fetch(
    `${env.SUPABASE_URL}/rest/v1/onewindow_curator_leads?id=eq.${leadId}`,
    {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
      body: JSON.stringify({
        status: 'converted',
        converted_at: new Date().toISOString(),
        converted_to_client_id: clientId,
      }),
    }
  );
  if (!res.ok) {
    const t = await res.text();
    throw new Error(`lead update failed (${res.status}): ${t}`);
  }
}

// Mark a lead as in-chat (prospect). Unlike markLeadConverted, this does
// NOT set converted_to_client_id, so the lead stays visible in the Leads
// tab under the "In chat" filter. converted_to_client_id is only set
// later, at promote-client time.
async function markLeadInChat(env, leadId) {
  const res = await fetch(
    `${env.SUPABASE_URL}/rest/v1/onewindow_curator_leads?id=eq.${leadId}`,
    {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
      body: JSON.stringify({ status: 'in_chat' }),
    }
  );
  if (!res.ok) {
    const t = await res.text();
    throw new Error(`lead in_chat update failed (${res.status}): ${t}`);
  }
}

async function sendInviteEmail(env, lead, advisor, actionLink) {
  const firstName = (lead.name || '').split(' ')[0] || 'there';
  const advisorName = (advisor.full_name || 'your advisor').split(' ')[0];

  const subject = `Welcome to Curator — your portal is ready`;

  const text = [
    `Hi ${firstName},`,
    ``,
    `Thanks for getting in touch with Curator. ${advisorName} has set up a client portal for you.`,
    ``,
    `Set your password to get started:`,
    actionLink,
    ``,
    `Inside the portal you'll be able to:`,
    `  • Upload bank statements, invoices, and compliance documents securely`,
    `  • Track tasks and deadlines we share with you`,
    `  • Message your advisor directly`,
    ``,
    `If you have any questions, just reply to this email and ${advisorName} will get back to you.`,
    ``,
    `— The Curator team`,
    `A NIMBY product`,
  ].join('\n');

  const html = `
<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #fbf6ec; padding: 0;">

  <div style="background: #0c3a4a; padding: 36px 32px; text-align: center;">
    <div style="display: inline-block; width: 32px; height: 32px; border-radius: 50%; background: linear-gradient(135deg, #e8dec4 0%, #c9a87c 100%); margin-bottom: 14px;"></div>
    <div style="font-family: Georgia, serif; font-size: 13px; letter-spacing: 5px; color: #e8dec4;">CURATOR</div>
    <div style="font-family: Georgia, serif; font-size: 13px; color: #c9a87c; font-style: italic; margin-top: 4px;">your business, looked after.</div>
  </div>

  <div style="background: #fbf6ec; padding: 36px 32px;">
    <h1 style="font-family: Georgia, serif; font-size: 26px; font-weight: 500; color: #0c3a4a; margin: 0 0 16px;">
      Welcome, ${escapeHtml(firstName)}.
    </h1>

    <p style="font-size: 15px; color: #2d2418; line-height: 1.6; margin: 0 0 22px;">
      Thanks for getting in touch with Curator. ${escapeHtml(advisorName)} from our team has set up a private client portal for you. One quick step to get going:
    </p>

    <div style="background: #ffffff; border-radius: 4px; padding: 22px; border-left: 3px solid #c9a87c; margin-bottom: 28px;">
      <h2 style="font-family: Georgia, serif; font-size: 20px; color: #0c3a4a; margin: 0 0 8px; font-weight: 500;">Set up your portal</h2>
      <p style="font-size: 13px; color: #6b5d4a; line-height: 1.5; margin: 0 0 14px;">
        One click to set your password and step inside.
      </p>
      <a href="${actionLink}" style="display: inline-block; background: #0c3a4a; color: #fbf6ec; padding: 12px 22px; text-decoration: none; font-weight: 600; letter-spacing: 1.5px; font-size: 11px; text-transform: uppercase; border-radius: 3px;">
        Set up your portal
      </a>
    </div>

    <div style="border-top: 1px solid #e8dec4; padding-top: 20px; margin-top: 8px;">
      <p style="font-size: 13px; color: #6b5d4a; line-height: 1.6; margin: 0 0 12px;">
        Once inside, you'll be able to:
      </p>
      <ul style="font-size: 13px; color: #6b5d4a; line-height: 1.8; margin: 0 0 16px; padding-left: 18px;">
        <li>Upload bank statements, invoices, and compliance documents securely</li>
        <li>Track tasks and deadlines we share with you</li>
        <li>Message your advisor directly</li>
      </ul>
      <p style="font-size: 13px; color: #6b5d4a; line-height: 1.6; margin: 0;">
        Questions? Just reply to this email — ${escapeHtml(advisorName)} will get back to you.
      </p>
    </div>
  </div>

  <div style="background: #f4ede0; padding: 18px 32px; text-align: center; font-size: 11px; color: #9a8d77; letter-spacing: 1px;">
    <em>A NIMBY product</em>
  </div>

</div>
  `;

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
    },
    body: JSON.stringify({
      from: env.FROM_EMAIL,
      to: [lead.email],
      subject,
      text,
      html,
    }),
  });

  if (!res.ok) {
    const t = await res.text();
    throw new Error(`Resend send failed (${res.status}): ${t}`);
  }
  return await res.json();
}

// ─── Email a prospect a "let's talk" set-password link (lighter than full onboarding) ───
async function sendProspectChatEmail(env, lead, advisor, actionLink) {
  const firstName = (lead.name || '').split(' ')[0] || 'there';
  const advisorName = (advisor.full_name || 'your advisor').split(' ')[0];

  const subject = `Curator — let's talk`;

  const text = [
    `Hi ${firstName},`,
    ``,
    `Thanks for reaching out to Curator. ${advisorName} would like to talk through what you need before anything formal starts.`,
    ``,
    `Set a password to open a private message thread with ${advisorName}:`,
    actionLink,
    ``,
    `There's no commitment — this is just a place to ask questions and figure out the right next step together.`,
    ``,
    `— The Curator team`,
    `A NIMBY product`,
  ].join('\n');

  const html = `
<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #fbf6ec; padding: 0;">

  <div style="background: #0c3a4a; padding: 36px 32px; text-align: center;">
    <div style="display: inline-block; width: 32px; height: 32px; border-radius: 50%; background: linear-gradient(135deg, #e8dec4 0%, #c9a87c 100%); margin-bottom: 14px;"></div>
    <div style="font-family: Georgia, serif; font-size: 13px; letter-spacing: 5px; color: #e8dec4;">CURATOR</div>
    <div style="font-family: Georgia, serif; font-size: 13px; color: #c9a87c; font-style: italic; margin-top: 4px;">let's talk.</div>
  </div>

  <div style="background: #fbf6ec; padding: 36px 32px;">
    <h1 style="font-family: Georgia, serif; font-size: 26px; font-weight: 500; color: #0c3a4a; margin: 0 0 16px;">
      Hi ${escapeHtml(firstName)}.
    </h1>

    <p style="font-size: 15px; color: #2d2418; line-height: 1.6; margin: 0 0 22px;">
      Thanks for reaching out to Curator. ${escapeHtml(advisorName)} would like to talk through what you need before anything formal starts — no commitment, just a conversation.
    </p>

    <div style="background: #ffffff; border-radius: 4px; padding: 22px; border-left: 3px solid #c9a87c; margin-bottom: 28px;">
      <h2 style="font-family: Georgia, serif; font-size: 20px; color: #0c3a4a; margin: 0 0 8px; font-weight: 500;">Open a private chat</h2>
      <p style="font-size: 13px; color: #6b5d4a; line-height: 1.5; margin: 0 0 14px;">
        Set a password to message ${escapeHtml(advisorName)} directly.
      </p>
      <a href="${actionLink}" style="display: inline-block; background: #0c3a4a; color: #fbf6ec; padding: 12px 22px; text-decoration: none; font-weight: 600; letter-spacing: 1.5px; font-size: 11px; text-transform: uppercase; border-radius: 3px;">
        Start the conversation
      </a>
    </div>

    <p style="font-size: 13px; color: #6b5d4a; line-height: 1.6; margin: 0;">
      Prefer email? Just reply here and ${escapeHtml(advisorName)} will get back to you.
    </p>
  </div>

  <div style="background: #f4ede0; padding: 18px 32px; text-align: center; font-size: 11px; color: #9a8d77; letter-spacing: 1px;">
    <em>A NIMBY product</em>
  </div>

</div>
  `;

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
    },
    body: JSON.stringify({
      from: env.FROM_EMAIL,
      to: [lead.email],
      subject,
      text,
      html,
    }),
  });

  if (!res.ok) {
    const t = await res.text();
    throw new Error(`Resend send failed (${res.status}): ${t}`);
  }
  return await res.json();
}

// ─── Email an advisor their set-password / welcome link ───
async function sendAdvisorInviteEmail(env, advisorEmail, advisorFullName, inviterName, actionLink) {
  const firstName = (advisorFullName || '').split(' ')[0] || 'there';
  const fromName = (inviterName || 'The Curator team').split(' ')[0];

  const subject = `You've been added as a Curator advisor`;

  const text = [
    `Hi ${firstName},`,
    ``,
    `${fromName} has added you as an advisor on the Curator portal.`,
    ``,
    `Set your password to sign in:`,
    actionLink,
    ``,
    `Once you're in, you'll see the clients assigned to you. You can track their tasks and deadlines, review the documents they upload, and message them directly.`,
    ``,
    `— The Curator team`,
    `A NIMBY product`,
  ].join('\n');

  const html = `
<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #fbf6ec; padding: 0;">

  <div style="background: #0c3a4a; padding: 36px 32px; text-align: center;">
    <div style="display: inline-block; width: 32px; height: 32px; border-radius: 50%; background: linear-gradient(135deg, #e8dec4 0%, #c9a87c 100%); margin-bottom: 14px;"></div>
    <div style="font-family: Georgia, serif; font-size: 13px; letter-spacing: 5px; color: #e8dec4;">CURATOR</div>
    <div style="font-family: Georgia, serif; font-size: 13px; color: #c9a87c; font-style: italic; margin-top: 4px;">advisor access</div>
  </div>

  <div style="background: #fbf6ec; padding: 36px 32px;">
    <h1 style="font-family: Georgia, serif; font-size: 26px; font-weight: 500; color: #0c3a4a; margin: 0 0 16px;">
      Welcome aboard, ${escapeHtml(firstName)}.
    </h1>

    <p style="font-size: 15px; color: #2d2418; line-height: 1.6; margin: 0 0 22px;">
      ${escapeHtml(fromName)} has added you as an advisor on the Curator portal. One quick step to get going:
    </p>

    <div style="background: #ffffff; border-radius: 4px; padding: 22px; border-left: 3px solid #c9a87c; margin-bottom: 28px;">
      <h2 style="font-family: Georgia, serif; font-size: 20px; color: #0c3a4a; margin: 0 0 8px; font-weight: 500;">Set your password</h2>
      <p style="font-size: 13px; color: #6b5d4a; line-height: 1.5; margin: 0 0 14px;">
        One click to set your password and sign in.
      </p>
      <a href="${actionLink}" style="display: inline-block; background: #0c3a4a; color: #fbf6ec; padding: 12px 22px; text-decoration: none; font-weight: 600; letter-spacing: 1.5px; font-size: 11px; text-transform: uppercase; border-radius: 3px;">
        Set your password
      </a>
    </div>

    <div style="border-top: 1px solid #e8dec4; padding-top: 20px; margin-top: 8px;">
      <p style="font-size: 13px; color: #6b5d4a; line-height: 1.6; margin: 0 0 12px;">
        Once you're signed in, you'll be able to:
      </p>
      <ul style="font-size: 13px; color: #6b5d4a; line-height: 1.8; margin: 0 0 16px; padding-left: 18px;">
        <li>See the clients assigned to you</li>
        <li>Track their tasks and compliance deadlines</li>
        <li>Review documents they upload</li>
        <li>Message them directly</li>
      </ul>
    </div>
  </div>

  <div style="background: #f4ede0; padding: 18px 32px; text-align: center; font-size: 11px; color: #9a8d77; letter-spacing: 1px;">
    <em>A NIMBY product</em>
  </div>

</div>
  `;

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${env.RESEND_API_KEY}`,
    },
    body: JSON.stringify({
      from: env.FROM_EMAIL,
      to: [advisorEmail],
      subject,
      text,
      html,
    }),
  });

  if (!res.ok) {
    const t = await res.text();
    throw new Error(`Resend send failed (${res.status}): ${t}`);
  }
  return await res.json();
}

// ─── Insert the curator_advisor_profiles row for a new advisor ───
async function upsertAdvisorProfile(env, userId, fullName) {
  // Already present? (e.g. re-invite of an existing user)
  const checkRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_advisor_profiles?user_id=eq.${userId}&select=user_id,role`,
    {
      headers: {
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
    }
  );
  const existing = await checkRes.json();
  if (existing && existing.length > 0) {
    // Re-activate but never silently demote/promote an existing role.
    const patchRes = await fetch(
      `${env.SUPABASE_URL}/rest/v1/curator_advisor_profiles?user_id=eq.${userId}`,
      {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
          'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        },
        body: JSON.stringify({ is_active: true, full_name: fullName || existing[0].full_name }),
      }
    );
    if (!patchRes.ok) {
      const t = await patchRes.text();
      throw new Error(`advisor profile reactivate failed (${patchRes.status}): ${t}`);
    }
    return { reactivated: true, role: existing[0].role };
  }

  const insRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_advisor_profiles`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        'Prefer': 'return=representation',
      },
      body: JSON.stringify({
        user_id: userId,
        full_name: fullName || '',
        role: 'advisor',
        is_active: true,
      }),
    }
  );
  if (!insRes.ok) {
    const t = await insRes.text();
    throw new Error(`advisor profile insert failed (${insRes.status}): ${t}`);
  }
  return { reactivated: false, role: 'advisor' };
}

async function handleInviteClient(request, env, origin) {
  const advisorCheck = await verifyAdvisor(request, env);
  if (advisorCheck.error) {
    return json({ ok: false, error: advisorCheck.error }, advisorCheck.status, origin);
  }
  const advisor = advisorCheck.advisor;
  const inviterUserId = advisorCheck.user.id;

  let payload;
  try { payload = await request.json(); }
  catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }

  const leadId = (payload.lead_id || '').trim();
  if (!leadId) return json({ ok: false, error: 'Missing lead_id' }, 400, origin);

  // mode: 'prospect' = lighter "let's talk" invite, client status=prospect,
  //                    lead marked in_chat (stays in Leads tab, not converted)
  //       'full'     = full onboarding invite, client status=active, lead converted
  const mode = (payload.mode === 'prospect') ? 'prospect' : 'full';

  const leadRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/onewindow_curator_leads?id=eq.${leadId}&select=*`,
    {
      headers: {
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
    }
  );
  if (!leadRes.ok) {
    return json({ ok: false, error: 'Could not fetch lead' }, 500, origin);
  }
  const leads = await leadRes.json();
  if (!leads || leads.length === 0) {
    return json({ ok: false, error: 'Lead not found' }, 404, origin);
  }
  const lead = leads[0];

  if (!lead.email) {
    return json({ ok: false, error: 'Lead has no email' }, 400, origin);
  }
  if (lead.converted_to_client_id) {
    return json({ ok: false, error: 'Lead is already converted' }, 400, origin);
  }

  // Auto-assign the new client to whoever invites it (the super_admin),
  // unless the lead already carries an explicit advisor assignment.
  if (!lead.assigned_advisor_id) {
    lead.assigned_advisor_id = inviterUserId;
  }

  try {
    const { user } = await createOrFindAuthUser(env, lead.email, lead.name);
    const clientStatus = (mode === 'prospect') ? 'prospect' : 'active';
    const clientId = await upsertClientForUser(env, user, lead, clientStatus);
    const actionLink = await generatePasswordSetLink(env, lead.email);

    if (mode === 'prospect') {
      await sendProspectChatEmail(env, lead, advisor, actionLink);
      await markLeadInChat(env, leadId);
    } else {
      await sendInviteEmail(env, lead, advisor, actionLink);
      await markLeadConverted(env, leadId, clientId);
    }

    return json({
      ok: true,
      mode,
      client_id: clientId,
      client_status: clientStatus,
      auth_user_id: user.id,
      assigned_advisor_id: lead.assigned_advisor_id,
      action_link: actionLink,
      portal_url_seen_by_worker: env.PORTAL_URL,
      message: (mode === 'prospect') ? 'Chat invite sent.' : 'Invite sent.',
    }, 200, origin);

  } catch (err) {
    console.error('invite-client error:', err && err.message);
    return json({ ok: false, error: err && err.message ? err.message : 'Unknown error' }, 500, origin);
  }
}

// POST /attach-login  { client_id }  — give an existing portal-less client a login.
// Creates (or links) an auth user for the client's email, sets
// curator_clients.user_id on the SAME row, flips status to active, and emails
// the set-password link. This turns a "working" client (created via
// curator_start_working_client, user_id null) into a full portal WITHOUT
// creating a duplicate client row — their fees/tasks/files stay attached.
async function handleAttachLogin(request, env, origin) {
  const advisorCheck = await verifyAdvisor(request, env);
  if (advisorCheck.error) {
    return json({ ok: false, error: advisorCheck.error }, advisorCheck.status, origin);
  }
  const advisor = advisorCheck.advisor;
  const callerId = advisorCheck.user.id;

  let payload;
  try { payload = await request.json(); }
  catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }

  const clientId = (payload.client_id || '').trim();
  if (!clientId) return json({ ok: false, error: 'Missing client_id' }, 400, origin);

  const client = await fetchClient(env, clientId);
  if (!client) return json({ ok: false, error: 'Client not found' }, 404, origin);

  // Only the assigned advisor (or a super admin) may issue a portal for them.
  if (advisor.role !== 'super_admin' &&
      client.assigned_advisor_id &&
      client.assigned_advisor_id !== callerId) {
    return json({ ok: false, error: 'This client is assigned to another advisor.' }, 403, origin);
  }
  if (client.user_id) {
    return json({ ok: false, error: 'This client already has a portal login.' }, 400, origin);
  }
  if (!client.email) {
    return json({ ok: false, error: 'This client has no email — add one before creating a portal.' }, 400, origin);
  }

  try {
    const { user } = await createOrFindAuthUser(env, client.email, client.full_name);

    // Guard: that auth user must not already belong to a DIFFERENT client.
    const dupeRes = await fetch(
      `${env.SUPABASE_URL}/rest/v1/curator_clients?user_id=eq.${user.id}&select=id`,
      {
        headers: {
          'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
          'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        },
      }
    );
    const dupes = dupeRes.ok ? await dupeRes.json() : [];
    if (dupes && dupes.some(d => d.id !== clientId)) {
      return json({ ok: false, error: 'That email already has a Curator portal under another client.' }, 409, origin);
    }

    // Link the login to THIS existing client row and unlock the full portal.
    const upRes = await fetch(
      `${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${clientId}`,
      {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
          'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        },
        body: JSON.stringify({ user_id: user.id, status: 'active', onboarding_complete: false }),
      }
    );
    if (!upRes.ok) {
      const t = await upRes.text();
      throw new Error(`client link failed (${upRes.status}): ${t}`);
    }

    const actionLink = await generatePasswordSetLink(env, client.email);
    const leadLike = { name: client.full_name || '', email: client.email };
    await sendInviteEmail(env, leadLike, advisor, actionLink);

    return json({
      ok: true,
      client_id: clientId,
      auth_user_id: user.id,
      new_status: 'active',
      action_link: actionLink,
      message: 'Portal created and set-password email sent.',
    }, 200, origin);

  } catch (err) {
    console.error('attach-login error:', err && err.message);
    return json({ ok: false, error: err && err.message ? err.message : 'Unknown error' }, 500, origin);
  }
}

// POST /update-client-email  { client_id, new_email }  — change a client's email.
// If the client has a login (user_id), this updates their AUTH email (their
// sign-in), keeping it confirmed so the existing password still works, and
// mirrors it into curator_clients. If they have no login yet, it just updates
// the record. Assigned-advisor-or-super-admin gated.
async function handleUpdateClientEmail(request, env, origin) {
  const advisorCheck = await verifyAdvisor(request, env);
  if (advisorCheck.error) {
    return json({ ok: false, error: advisorCheck.error }, advisorCheck.status, origin);
  }
  const advisor = advisorCheck.advisor;
  const callerId = advisorCheck.user.id;

  let payload;
  try { payload = await request.json(); }
  catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }

  const clientId = (payload.client_id || '').trim();
  const newEmail = (payload.new_email || '').trim().toLowerCase();
  if (!clientId) return json({ ok: false, error: 'Missing client_id' }, 400, origin);
  if (!newEmail || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(newEmail)) {
    return json({ ok: false, error: 'Invalid email' }, 400, origin);
  }

  const client = await fetchClient(env, clientId);
  if (!client) return json({ ok: false, error: 'Client not found' }, 404, origin);
  if (advisor.role !== 'super_admin' &&
      client.assigned_advisor_id &&
      client.assigned_advisor_id !== callerId) {
    return json({ ok: false, error: 'This client is assigned to another advisor.' }, 403, origin);
  }

  const h = {
    'Content-Type': 'application/json',
    'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
    'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
  };

  // Guard: new email must not already belong to a DIFFERENT client record.
  const dupeRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_clients?email=eq.${encodeURIComponent(newEmail)}&select=id`,
    { headers: { 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` } }
  );
  const dupes = dupeRes.ok ? await dupeRes.json() : [];
  if (dupes && dupes.some(d => d.id !== clientId)) {
    return json({ ok: false, error: 'Another client already uses that email.' }, 409, origin);
  }

  try {
    // Change the auth login first (only if they have one).
    if (client.user_id) {
      const authRes = await fetch(`${env.SUPABASE_URL}/auth/v1/admin/users/${client.user_id}`, {
        method: 'PUT',
        headers: h,
        body: JSON.stringify({ email: newEmail, email_confirm: true }),
      });
      if (!authRes.ok) {
        const t = await authRes.text();
        let eb = {}; try { eb = JSON.parse(t); } catch { /* not JSON */ }
        const exists =
          eb.error_code === 'email_exists' ||
          eb.code === 'email_exists' ||
          /email.*exist|already.*regist/i.test(t);
        return json(
          { ok: false, error: exists ? 'That email is already registered to another account.' : `Auth email update failed: ${t}` },
          exists ? 409 : 500,
          origin
        );
      }
    }

    // Mirror into the client record.
    const upRes = await fetch(`${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${clientId}`, {
      method: 'PATCH',
      headers: h,
      body: JSON.stringify({ email: newEmail }),
    });
    if (!upRes.ok) {
      const t = await upRes.text();
      return json({ ok: false, error: `Record update failed: ${t}` }, 500, origin);
    }

    return json({
      ok: true,
      client_id: clientId,
      new_email: newEmail,
      login_changed: !!client.user_id,
      message: client.user_id ? 'Login email updated.' : 'Email updated.',
    }, 200, origin);

  } catch (err) {
    console.error('update-client-email error:', err && err.message);
    return json({ ok: false, error: err && err.message ? err.message : 'Unknown error' }, 500, origin);
  }
}

async function handleInviteAdvisor(request, env, origin) {
  const advisorCheck = await verifyAdvisor(request, env);
  if (advisorCheck.error) {
    return json({ ok: false, error: advisorCheck.error }, advisorCheck.status, origin);
  }
  // Only super_admins can create advisor accounts.
  if (advisorCheck.advisor.role !== 'super_admin') {
    return json({ ok: false, error: 'Only a super admin can invite advisors' }, 403, origin);
  }
  const inviter = advisorCheck.advisor;

  let payload;
  try { payload = await request.json(); }
  catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }

  const email = (payload.email || '').trim().toLowerCase();
  const fullName = (payload.full_name || '').trim();
  if (!email) return json({ ok: false, error: 'Missing email' }, 400, origin);
  if (!fullName) return json({ ok: false, error: 'Missing full_name' }, 400, origin);

  try {
    const { user } = await createOrFindAuthUser(env, email, fullName);
    const profile = await upsertAdvisorProfile(env, user.id, fullName);
    const actionLink = await generatePasswordSetLink(env, email);
    await sendAdvisorInviteEmail(env, email, fullName, inviter.full_name, actionLink);

    return json({
      ok: true,
      advisor_user_id: user.id,
      role: profile.role,
      reactivated: profile.reactivated,
      message: profile.reactivated ? 'Existing advisor re-activated; set-password email sent.' : 'Advisor invited.',
    }, 200, origin);

  } catch (err) {
    console.error('invite-advisor error:', err && err.message);
    return json({ ok: false, error: err && err.message ? err.message : 'Unknown error' }, 500, origin);
  }
}

// Promote a prospect client to active (full onboarding). Super-admin only.
// Flips status prospect->active, links + converts the originating lead,
// and optionally sends the full onboarding email.
// ============================================================
// Client deactivate + 15-day deletion grace period
// ============================================================

const GRACE_DAYS = 15;

// Send the "your account is closing" notice to a client.
async function sendClosingNoticeEmail(env, client, dueAt) {
  if (!client.email) return;
  const firstName = (client.full_name || '').split(' ')[0] || 'there';
  const dueStr = new Date(dueAt).toLocaleDateString('en-GB', { year: 'numeric', month: 'long', day: 'numeric' });
  const subject = `Your Curator account is scheduled to close`;
  const text = [
    `Hi ${firstName},`,
    ``,
    `Your Curator account is scheduled to be closed on ${dueStr}.`,
    ``,
    `If you'd like a copy of your documents or records before then, please contact us by that date and we'll arrange it.`,
    ``,
    `After ${dueStr}, your account and all associated data will be permanently removed.`,
    ``,
    `If you believe this is a mistake, reply to this email as soon as possible.`,
    ``,
    `— The Curator team`,
    `A NIMBY product`,
  ].join('\n');
  const html = `
<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #fbf6ec; padding: 0;">
  <div style="background: #0c3a4a; padding: 32px; text-align: center;">
    <div style="font-family: Georgia, serif; font-size: 13px; letter-spacing: 5px; color: #e8dec4;">CURATOR</div>
    <div style="font-family: Georgia, serif; font-size: 13px; color: #c9a87c; font-style: italic; margin-top: 4px;">account notice</div>
  </div>
  <div style="background: #fbf6ec; padding: 32px;">
    <h1 style="font-family: Georgia, serif; font-size: 24px; font-weight: 500; color: #0c3a4a; margin: 0 0 16px;">Your account is scheduled to close</h1>
    <p style="font-size: 15px; color: #2d2418; line-height: 1.6; margin: 0 0 18px;">Hi ${escapeHtml(firstName)}, your Curator account is scheduled to be closed on <strong>${escapeHtml(dueStr)}</strong>.</p>
    <div style="background: #ffffff; border-radius: 4px; padding: 18px; border-left: 3px solid #c9a87c; margin-bottom: 20px;">
      <p style="font-size: 13px; color: #6b5d4a; line-height: 1.6; margin: 0;">If you'd like a copy of your documents or records, please contact us before <strong>${escapeHtml(dueStr)}</strong> and we'll arrange it. After that date, your account and all associated data will be permanently removed.</p>
    </div>
    <p style="font-size: 13px; color: #6b5d4a; line-height: 1.6; margin: 0;">If you believe this is a mistake, just reply to this email as soon as possible.</p>
  </div>
  <div style="background: #f4ede0; padding: 16px 32px; text-align: center; font-size: 11px; color: #9a8d77; letter-spacing: 1px;"><em>A NIMBY product</em></div>
</div>`;
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${env.RESEND_API_KEY}` },
    body: JSON.stringify({ from: env.FROM_EMAIL, to: [client.email], subject, text, html }),
  });
  // Non-fatal: a failed notice shouldn't block scheduling.
  return res.ok;
}

// Delete every storage object under a client's folder in curator-files.
// Files are namespaced as `<client_id>/<...>/<file>` (the first path segment
// is ALWAYS the client_id — see the portal upload code and storage RLS, which
// parses foldername[1] as client_id). The recursive walk below catches any
// nested company/category/year subfolders. Returns count removed.
async function wipeClientStorage(env, clientId) {
  const bucket = 'curator-files';
  let removed = 0;

  // Recursively list and collect object paths under the prefix.
  async function listFolder(prefix) {
    let paths = [];
    let offset = 0;
    // Page through this folder level
    while (true) {
      const res = await fetch(`${env.SUPABASE_URL}/storage/v1/object/list/${bucket}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
          'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        },
        body: JSON.stringify({ prefix, limit: 100, offset, sortBy: { column: 'name', order: 'asc' } }),
      });
      if (!res.ok) break;
      const items = await res.json();
      if (!Array.isArray(items) || items.length === 0) break;
      for (const it of items) {
        // A folder entry has id === null; a file has a real id + metadata.
        const childPath = prefix ? `${prefix}/${it.name}` : it.name;
        if (it.id === null || (it.metadata == null && !it.updated_at)) {
          // treat as folder, recurse
          const sub = await listFolder(childPath);
          paths = paths.concat(sub);
        } else {
          paths.push(childPath);
        }
      }
      if (items.length < 100) break;
      offset += 100;
    }
    return paths;
  }

  const allPaths = await listFolder(clientId);
  if (allPaths.length === 0) return 0;

  // Delete in batches of 100
  for (let i = 0; i < allPaths.length; i += 100) {
    const batch = allPaths.slice(i, i + 100);
    const delRes = await fetch(`${env.SUPABASE_URL}/storage/v1/object/${bucket}`, {
      method: 'DELETE',
      headers: {
        'Content-Type': 'application/json',
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
      body: JSON.stringify({ prefixes: batch }),
    });
    if (delRes.ok) removed += batch.length;
  }
  return removed;
}

// Delete the auth user. With curator_clients.user_id ON DELETE CASCADE,
// this removes the client row and (via further cascades) all tasks,
// files, messages, and workspace_seen rows.
async function deleteAuthUser(env, userId) {
  const res = await fetch(`${env.SUPABASE_URL}/auth/v1/admin/users/${userId}`, {
    method: 'DELETE',
    headers: {
      'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
      'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    },
  });
  if (!res.ok && res.status !== 404) {
    const t = await res.text();
    throw new Error(`auth user delete failed (${res.status}): ${t}`);
  }
}

// The actual wipe for one client row (already fetched). Storage first
// (paths vanish once curator_files cascades), then auth user, then log.
async function performWipe(env, client, method) {
  let storageCount = 0;
  // Storage is keyed by client_id (first path segment), so wipe by client.id —
  // this works whether or not the client has an auth user. Must run BEFORE
  // deleting the auth user, since that cascades curator_files DB rows away
  // (the bucket objects themselves do not cascade).
  try { storageCount = await wipeClientStorage(env, client.id); }
  catch (e) { console.error('storage wipe error:', e && e.message); }

  if (client.user_id) {
    await deleteAuthUser(env, client.user_id);
  } else {
    // No auth user (edge case) — delete the client row directly.
    await fetch(`${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${client.id}`, {
      method: 'DELETE',
      headers: {
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
    });
  }
  // Stamp the log row (match the open one for this client)
  await fetch(`${env.SUPABASE_URL}/rest/v1/curator_deletion_log?client_id=eq.${client.id}&wiped_at=is.null`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
      'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    },
    body: JSON.stringify({ wiped_at: new Date().toISOString(), wipe_method: method, storage_objects: storageCount }),
  });
  return storageCount;
}

async function fetchClient(env, clientId) {
  const res = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${clientId}&select=*`,
    { headers: { 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` } }
  );
  if (!res.ok) return null;
  const rows = await res.json();
  return (rows && rows.length) ? rows[0] : null;
}

// POST /schedule-deletion  { client_id }  (super_admin; client must be dormant)
async function handleScheduleDeletion(request, env, origin) {
  const chk = await verifyAdvisor(request, env);
  if (chk.error) return json({ ok: false, error: chk.error }, chk.status, origin);
  if (chk.advisor.role !== 'super_admin') return json({ ok: false, error: 'Only a super admin can schedule deletion' }, 403, origin);

  let payload; try { payload = await request.json(); } catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }
  const clientId = (payload.client_id || '').trim();
  if (!clientId) return json({ ok: false, error: 'Missing client_id' }, 400, origin);

  const client = await fetchClient(env, clientId);
  if (!client) return json({ ok: false, error: 'Client not found' }, 404, origin);
  if (client.status !== 'dormant') {
    return json({ ok: false, error: 'Client must be deactivated (dormant) before deletion can be scheduled' }, 400, origin);
  }

  const now = new Date();
  const due = new Date(now.getTime() + GRACE_DAYS * 24 * 60 * 60 * 1000);

  const upRes = await fetch(`${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${clientId}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` },
    body: JSON.stringify({ status: 'closing', deletion_scheduled_at: due.toISOString() }),
  });
  if (!upRes.ok) return json({ ok: false, error: 'Could not schedule: ' + await upRes.text() }, 500, origin);

  // Log row (open; wiped_at null)
  await fetch(`${env.SUPABASE_URL}/rest/v1/curator_deletion_log`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` },
    body: JSON.stringify({
      client_id: client.id, client_email: client.email, client_name: client.full_name,
      user_id: client.user_id, scheduled_by: chk.user.id,
      scheduled_at: now.toISOString(), due_at: due.toISOString(),
    }),
  });

  const emailed = await sendClosingNoticeEmail(env, client, due);
  return json({ ok: true, due_at: due.toISOString(), notice_emailed: emailed, message: 'Deletion scheduled.' }, 200, origin);
}

// POST /cancel-deletion  { client_id }  (super_admin)
async function handleCancelDeletion(request, env, origin) {
  const chk = await verifyAdvisor(request, env);
  if (chk.error) return json({ ok: false, error: chk.error }, chk.status, origin);
  if (chk.advisor.role !== 'super_admin') return json({ ok: false, error: 'Only a super admin can cancel deletion' }, 403, origin);

  let payload; try { payload = await request.json(); } catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }
  const clientId = (payload.client_id || '').trim();
  if (!clientId) return json({ ok: false, error: 'Missing client_id' }, 400, origin);

  const client = await fetchClient(env, clientId);
  if (!client) return json({ ok: false, error: 'Client not found' }, 404, origin);

  const upRes = await fetch(`${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${clientId}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` },
    body: JSON.stringify({ status: 'dormant', deletion_scheduled_at: null }),
  });
  if (!upRes.ok) return json({ ok: false, error: 'Could not cancel: ' + await upRes.text() }, 500, origin);

  // Remove the open (un-wiped) log row for this client.
  await fetch(`${env.SUPABASE_URL}/rest/v1/curator_deletion_log?client_id=eq.${clientId}&wiped_at=is.null`, {
    method: 'DELETE',
    headers: { 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` },
  });

  return json({ ok: true, message: 'Deletion cancelled; client returned to dormant.' }, 200, origin);
}

// POST /wipe-client  { client_id, confirm_name }  (super_admin; immediate, name-gated)
async function handleWipeClient(request, env, origin) {
  const chk = await verifyAdvisor(request, env);
  if (chk.error) return json({ ok: false, error: chk.error }, chk.status, origin);
  if (chk.advisor.role !== 'super_admin') return json({ ok: false, error: 'Only a super admin can wipe a client' }, 403, origin);

  let payload; try { payload = await request.json(); } catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }
  const clientId = (payload.client_id || '').trim();
  const confirmName = (payload.confirm_name || '').trim();
  if (!clientId) return json({ ok: false, error: 'Missing client_id' }, 400, origin);

  const client = await fetchClient(env, clientId);
  if (!client) return json({ ok: false, error: 'Client not found' }, 404, origin);

  // Normally must be in the closing window, UNLESS a super admin asks for an
  // immediate one-step delete (force:true). The typed name must match either way.
  if (client.status !== 'closing' && payload.force !== true) {
    return json({ ok: false, error: 'Client must be scheduled for deletion (closing) before an immediate wipe' }, 400, origin);
  }
  const expected = (client.full_name || '').trim();
  if (!confirmName || confirmName !== expected) {
    return json({ ok: false, error: 'Confirmation name does not match. Type the client name exactly to confirm.' }, 400, origin);
  }

  try {
    const count = await performWipe(env, client, 'manual_force');
    return json({ ok: true, wiped: true, storage_objects: count, message: 'Client permanently removed.' }, 200, origin);
  } catch (err) {
    console.error('wipe-client error:', err && err.message);
    return json({ ok: false, error: err && err.message ? err.message : 'Wipe failed' }, 500, origin);
  }
}

// POST /run-deletions  (cron; authed by NOTIFY_SECRET like /notify-advisor)
// Wipes all clients whose closing window has elapsed.
async function handleRunDeletions(request, env, origin) {
  const auth = request.headers.get('Authorization') || '';
  if (auth !== `Bearer ${env.NOTIFY_SECRET}`) {
    return json({ ok: false, error: 'Unauthorized' }, 401, origin);
  }
  const nowIso = new Date().toISOString();
  const dueRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_clients?status=eq.closing&deletion_scheduled_at=lte.${nowIso}&select=*`,
    { headers: { 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` } }
  );
  if (!dueRes.ok) return json({ ok: false, error: 'Due lookup failed' }, 500, origin);
  const due = await dueRes.json();

  const results = [];
  for (const client of (due || [])) {
    try {
      const count = await performWipe(env, client, 'cron');
      results.push({ client_id: client.id, ok: true, storage_objects: count });
    } catch (err) {
      results.push({ client_id: client.id, ok: false, error: err && err.message });
    }
  }
  return json({ ok: true, processed: results.length, results }, 200, origin);
}

async function handlePromoteClient(request, env, origin) {
  const advisorCheck = await verifyAdvisor(request, env);
  if (advisorCheck.error) {
    return json({ ok: false, error: advisorCheck.error }, advisorCheck.status, origin);
  }
  if (advisorCheck.advisor.role !== 'super_admin') {
    return json({ ok: false, error: 'Only a super admin can start onboarding' }, 403, origin);
  }
  const advisor = advisorCheck.advisor;

  let payload;
  try { payload = await request.json(); }
  catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }

  const clientId = (payload.client_id || '').trim();
  if (!clientId) return json({ ok: false, error: 'Missing client_id' }, 400, origin);
  const sendEmail = !!payload.send_email;

  try {
    // Fetch the client
    const cRes = await fetch(
      `${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${clientId}&select=*`,
      {
        headers: {
          'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
          'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        },
      }
    );
    if (!cRes.ok) return json({ ok: false, error: 'Client lookup failed' }, 500, origin);
    const cRows = await cRes.json();
    if (!cRows || cRows.length === 0) return json({ ok: false, error: 'Client not found' }, 404, origin);
    const client = cRows[0];

    // Flip status to active
    const upRes = await fetch(
      `${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${clientId}`,
      {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
          'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        },
        body: JSON.stringify({ status: 'active' }),
      }
    );
    if (!upRes.ok) {
      const t = await upRes.text();
      throw new Error(`client status update failed (${upRes.status}): ${t}`);
    }

    // Link + convert the originating lead (matched by email, not yet converted)
    let leadConverted = null;
    if (client.email) {
      const lRes = await fetch(
        `${env.SUPABASE_URL}/rest/v1/onewindow_curator_leads?email=eq.${encodeURIComponent(client.email)}&converted_to_client_id=is.null&select=id&order=created_at.desc&limit=1`,
        {
          headers: {
            'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
            'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
          },
        }
      );
      if (lRes.ok) {
        const lRows = await lRes.json();
        if (lRows && lRows.length > 0) {
          await markLeadConverted(env, lRows[0].id, clientId);
          leadConverted = lRows[0].id;
        }
      }
    }

    // Optionally send the full onboarding email (generates a fresh set-password link)
    let emailSent = false;
    if (sendEmail && client.email) {
      const actionLink = await generatePasswordSetLink(env, client.email);
      const leadLike = { name: client.full_name || '', email: client.email };
      await sendInviteEmail(env, leadLike, advisor, actionLink);
      emailSent = true;
    }

    return json({
      ok: true,
      client_id: clientId,
      new_status: 'active',
      lead_converted: leadConverted,
      email_sent: emailSent,
      message: 'Client onboarding started.',
    }, 200, origin);

  } catch (err) {
    console.error('promote-client error:', err && err.message);
    return json({ ok: false, error: err && err.message ? err.message : 'Unknown error' }, 500, origin);
  }
}

async function handleUpdateLead(request, env, origin) {
  const advisorCheck = await verifyAdvisor(request, env);
  if (advisorCheck.error) {
    return json({ ok: false, error: advisorCheck.error }, advisorCheck.status, origin);
  }

  let payload;
  try { payload = await request.json(); }
  catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }

  const leadId = (payload.lead_id || '').trim();
  if (!leadId) return json({ ok: false, error: 'Missing lead_id' }, 400, origin);

  const updates = {};
  const allowed = ['status', 'notes_internal', 'assigned_advisor_id', 'last_contacted_at'];
  for (const k of allowed) {
    if (payload[k] !== undefined) updates[k] = payload[k];
  }
  if (Object.keys(updates).length === 0) {
    return json({ ok: false, error: 'No updates supplied' }, 400, origin);
  }

  const res = await fetch(
    `${env.SUPABASE_URL}/rest/v1/onewindow_curator_leads?id=eq.${leadId}`,
    {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        'Prefer': 'return=representation',
      },
      body: JSON.stringify(updates),
    }
  );

  if (!res.ok) {
    const t = await res.text();
    return json({ ok: false, error: 'Update failed: ' + t }, 500, origin);
  }
  const rows = await res.json();
  return json({ ok: true, lead: rows[0] }, 200, origin);
}

async function handleNotifyAdvisor(request, env, origin) {
  const auth = request.headers.get('Authorization') || '';
  if (auth !== `Bearer ${env.NOTIFY_SECRET}`) {
    return json({ ok: false, error: 'Unauthorized' }, 401, origin);
  }

  let payload;
  try { payload = await request.json(); }
  catch { return json({ ok: false, error: 'Invalid JSON' }, 400, origin); }

  const eventType = payload.event_type;
  const clientId  = payload.client_id;
  const detail    = payload.detail || {};

  if (!eventType || !clientId) {
    return json({ ok: false, error: 'Missing event_type or client_id' }, 400, origin);
  }

  const clientRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${clientId}&select=full_name,email,business_name,assigned_advisor_id`,
    {
      headers: {
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
    }
  );
  if (!clientRes.ok) return json({ ok: false, error: 'Client lookup failed' }, 500, origin);
  const clients = await clientRes.json();
  if (!clients || clients.length === 0) return json({ ok: false, error: 'Client not found' }, 404, origin);
  const client = clients[0];

  // Notify the advisor assigned to THIS client. If the client is
  // unassigned, fall back to all active super_admins so nothing is
  // silently dropped.
  let recipientFilter;
  if (client.assigned_advisor_id) {
    recipientFilter = `user_id=eq.${client.assigned_advisor_id}&is_active=eq.true`;
  } else {
    recipientFilter = `role=eq.super_admin&is_active=eq.true`;
  }

  const advRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_advisor_profiles?${recipientFilter}&select=user_id,full_name`,
    {
      headers: {
        'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
        'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      },
    }
  );
  if (!advRes.ok) return json({ ok: false, error: 'Advisor lookup failed' }, 500, origin);
  const advisors = await advRes.json();
  if (!advisors || advisors.length === 0) return json({ ok: false, error: 'No recipient advisors' }, 404, origin);

  const advisorIds = advisors.map(a => a.user_id);
  const emails = [];
  for (const aid of advisorIds) {
    const aRes = await fetch(
      `${env.SUPABASE_URL}/auth/v1/admin/users/${aid}`,
      {
        headers: {
          'apikey': env.SUPABASE_SERVICE_ROLE_KEY,
          'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        },
      }
    );
    if (aRes.ok) {
      const a = await aRes.json();
      if (a && a.email) emails.push(a.email);
    }
  }
  if (emails.length === 0) return json({ ok: false, error: 'No advisor emails' }, 404, origin);

  const clientName  = client.full_name || client.email || 'A client';
  const portalUrl   = env.PORTAL_URL || 'https://onewindow.info/curator-portal.html';

  let subject, intro, bodyDetail;
  if (eventType === 'new_message') {
    subject = `Curator: New message from ${clientName}`;
    intro = `${clientName} just sent you a message.`;
    bodyDetail = detail.preview ? `<em>"${escapeHtml(detail.preview)}"</em>` : '';
  } else if (eventType === 'new_upload') {
    subject = `Curator: ${clientName} uploaded a document`;
    intro = `${clientName} just uploaded a document.`;
    bodyDetail = detail.filename ? `<strong>${escapeHtml(detail.filename)}</strong>` : '';
  } else {
    return json({ ok: false, error: 'Unknown event_type' }, 400, origin);
  }

  const html = `
<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, sans-serif; max-width: 560px; margin: 0 auto; background: #fbf6ec; padding: 0;">
  <div style="background: #0c3a4a; padding: 22px 26px; text-align: center;">
    <div style="font-family: Georgia, serif; font-size: 11px; letter-spacing: 4px; color: #e8dec4;">CURATOR · NOTIFICATION</div>
  </div>
  <div style="background: #fbf6ec; padding: 28px 26px;">
    <h2 style="font-family: Georgia, serif; font-size: 22px; color: #0c3a4a; margin: 0 0 12px; font-weight: 500;">${escapeHtml(intro)}</h2>
    ${bodyDetail ? `<p style="font-size: 14px; color: #6b5d4a; line-height: 1.6; margin: 0 0 22px; padding: 12px 14px; background: #ffffff; border-left: 3px solid #c9a87c; border-radius: 3px;">${bodyDetail}</p>` : ''}
    <p style="margin: 0 0 12px;">
      <a href="${portalUrl}" style="display: inline-block; background: #0c3a4a; color: #fbf6ec; padding: 11px 22px; text-decoration: none; font-weight: 600; letter-spacing: 1.5px; font-size: 11px; text-transform: uppercase; border-radius: 3px;">
        Open Curator portal
      </a>
    </p>
  </div>
  <div style="background: #f4ede0; padding: 14px 26px; text-align: center; font-size: 10px; color: #9a8d77; letter-spacing: 1px;">
    <em>A NIMBY product</em>
  </div>
</div>
  `;

  const text = `${intro}\n\n${detail.preview || detail.filename || ''}\n\nOpen the portal: ${portalUrl}`;

  const sendResults = [];
  for (const to of emails) {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${env.RESEND_API_KEY}`,
      },
      body: JSON.stringify({
        from: env.FROM_EMAIL || 'Curator <hello@accnimby.com>',
        to: [to],
        subject,
        text,
        html,
      }),
    });
    sendResults.push({ to, ok: res.ok, status: res.status });
  }

  return json({ ok: true, sent: sendResults.length, results: sendResults }, 200, origin);
}

// ============================================================
// Task notifications (client-facing): on-add notice + deadline reminders.
// Email only, via Resend. Active clients with a login only.
// ============================================================

// Shared HTML shell matching the Curator brand.
function taskEmailHtml(headline, firstName, bodyHtml, ctaUrl) {
  const cta = ctaUrl
    ? `<a href="${escapeHtml(ctaUrl)}" style="display:inline-block; background:#0c3a4a; color:#e8dec4; text-decoration:none; font-size:14px; padding:11px 22px; border-radius:4px; margin-top:6px;">Open your portal →</a>`
    : '';
  return `
<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, sans-serif; max-width: 600px; margin: 0 auto; background: #fbf6ec;">
  <div style="background: #0c3a4a; padding: 32px; text-align: center;">
    <div style="font-family: Georgia, serif; font-size: 13px; letter-spacing: 5px; color: #e8dec4;">CURATOR</div>
    <div style="font-family: Georgia, serif; font-size: 13px; color: #c9a87c; font-style: italic; margin-top: 4px;">compliance update</div>
  </div>
  <div style="background: #fbf6ec; padding: 32px;">
    <h1 style="font-family: Georgia, serif; font-size: 22px; font-weight: 500; color: #0c3a4a; margin: 0 0 16px;">${escapeHtml(headline)}</h1>
    <p style="font-size: 15px; color: #2d2418; line-height: 1.6; margin: 0 0 18px;">Hi ${escapeHtml(firstName)},</p>
    ${bodyHtml}
    ${cta}
  </div>
  <div style="background: #f4ede0; padding: 16px 32px; text-align: center; font-size: 11px; color: #9a8d77; letter-spacing: 1px;"><em>A NIMBY product</em></div>
</div>`;
}

function fmtDateLong(dateStr) {
  if (!dateStr) return '';
  return new Date(dateStr + 'T00:00:00').toLocaleDateString('en-GB', { year: 'numeric', month: 'long', day: 'numeric' });
}

// Send the "a new task was added" notice.
async function sendTaskAddedEmail(env, client, task) {
  if (!client || !client.email) return false;
  const firstName = (client.full_name || '').split(' ')[0] || 'there';
  const due = task.due_date ? fmtDateLong(task.due_date) : null;
  const isCompliance = !!task.is_compliance;
  const subject = isCompliance
    ? `New compliance item: ${task.title}`
    : `New task added: ${task.title}`;

  const lines = [
    `Hi ${firstName},`,
    ``,
    isCompliance
      ? `We've added a new compliance item to your account: ${task.title}.`
      : `We've added a new task to your account: ${task.title}.`,
  ];
  if (task.description) lines.push(``, task.description);
  if (due) lines.push(``, `Deadline: ${due}.`);
  lines.push(``, `You can view the details any time in your portal.`, ``, `— The Curator team`, `A NIMBY product`);

  const bodyHtml = `
    <p style="font-size: 15px; color: #2d2418; line-height: 1.6; margin: 0 0 14px;">
      We've added a new ${isCompliance ? 'compliance item' : 'task'} to your account:
      <strong>${escapeHtml(task.title)}</strong>.
    </p>
    ${task.description ? `<p style="font-size: 14px; color: #6b5d4a; line-height: 1.6; margin: 0 0 14px;">${escapeHtml(task.description)}</p>` : ''}
    ${due ? `<div style="background:#fff; border-radius:4px; padding:14px 18px; border-left:3px solid #c9a87c; margin-bottom:18px;"><span style="font-size:13px; color:#6b5d4a;">Deadline</span><br><strong style="font-size:15px; color:#0c3a4a;">${escapeHtml(due)}</strong></div>` : ''}`;

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${env.RESEND_API_KEY}` },
    body: JSON.stringify({
      from: env.FROM_EMAIL,
      to: [client.email],
      subject,
      text: lines.join('\n'),
      html: taskEmailHtml(isCompliance ? 'New compliance item' : 'New task added', firstName, bodyHtml, env.PORTAL_URL),
    }),
  });
  return res.ok;
}

// Send a deadline reminder ("X days left").
async function sendTaskReminderEmail(env, client, task, daysLeft) {
  if (!client || !client.email) return false;
  const firstName = (client.full_name || '').split(' ')[0] || 'there';
  const due = fmtDateLong(task.due_date);
  const whenPhrase = daysLeft <= 0 ? 'is due today' : (daysLeft === 1 ? 'is due tomorrow' : `is due in ${daysLeft} days`);
  const subject = `Reminder: ${task.title} ${whenPhrase}`;

  const text = [
    `Hi ${firstName},`,
    ``,
    `This is a reminder that "${task.title}" ${whenPhrase} (${due}).`,
    ``,
    `Please make sure everything's in order before the deadline. You can check the details in your portal.`,
    ``,
    `— The Curator team`,
    `A NIMBY product`,
  ].join('\n');

  const bodyHtml = `
    <p style="font-size: 15px; color: #2d2418; line-height: 1.6; margin: 0 0 14px;">
      This is a reminder that <strong>${escapeHtml(task.title)}</strong> ${escapeHtml(whenPhrase)}.
    </p>
    <div style="background:#fff; border-radius:4px; padding:14px 18px; border-left:3px solid ${daysLeft <= 0 ? '#a3372a' : '#c9a87c'}; margin-bottom:18px;">
      <span style="font-size:13px; color:#6b5d4a;">Deadline</span><br>
      <strong style="font-size:15px; color:#0c3a4a;">${escapeHtml(due)}</strong>
    </div>
    <p style="font-size: 13px; color: #6b5d4a; line-height: 1.6; margin: 0 0 18px;">Please make sure everything's in order before then. The details are in your portal.</p>`;

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${env.RESEND_API_KEY}` },
    body: JSON.stringify({
      from: env.FROM_EMAIL,
      to: [client.email],
      subject,
      text,
      html: taskEmailHtml('Deadline reminder', firstName, bodyHtml, env.PORTAL_URL),
    }),
  });
  return res.ok;
}

// POST /notify-task  { task_id }  — called by the portal after adding a task.
// Emails the client IF active and has a login (user_id present).
async function handleNotifyTask(request, env, origin) {
  const chk = await verifyAdvisor(request, env);
  if (chk.error) return json({ ok: false, error: chk.error }, chk.status, origin);

  let body;
  try { body = await request.json(); } catch { return json({ ok: false, error: 'Bad JSON' }, 400, origin); }
  const taskId = body && body.task_id;
  if (!taskId) return json({ ok: false, error: 'task_id required' }, 400, origin);

  const h = { 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` };

  // Fetch the task.
  const tRes = await fetch(`${env.SUPABASE_URL}/rest/v1/curator_tasks?id=eq.${taskId}&select=*`, { headers: h });
  if (!tRes.ok) return json({ ok: false, error: 'Task lookup failed' }, 502, origin);
  const tasks = await tRes.json();
  const task = tasks && tasks[0];
  if (!task) return json({ ok: false, error: 'Task not found' }, 404, origin);

  // Fetch the client; gate on active status + has login.
  const cRes = await fetch(`${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${task.client_id}&select=*`, { headers: h });
  if (!cRes.ok) return json({ ok: false, error: 'Client lookup failed' }, 502, origin);
  const clients = await cRes.json();
  const client = clients && clients[0];
  if (!client) return json({ ok: false, error: 'Client not found' }, 404, origin);

  if (client.status !== 'active' || !client.user_id) {
    return json({ ok: true, emailed: false, reason: 'client not active or has no login' }, 200, origin);
  }
  if (!client.email) {
    return json({ ok: true, emailed: false, reason: 'client has no email' }, 200, origin);
  }

  const emailed = await sendTaskAddedEmail(env, client, task);
  return json({ ok: true, emailed }, 200, origin);
}

// Daily reminder sweep: for each active client with a login, find tasks
// whose deadline is exactly one of their notify_days_before milestones away,
// and email — once per (task, milestone, due_date) via curator_task_reminders.
async function runTaskReminders(env) {
  const h = { 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` };
  const today = new Date(); today.setHours(0, 0, 0, 0);

  // Pull open/pending tasks that have a due date and at least one notify milestone.
  const tRes = await fetch(
    `${env.SUPABASE_URL}/rest/v1/curator_tasks?status=in.(open,pending)&due_date=not.is.null&select=*`,
    { headers: h }
  );
  if (!tRes.ok) return;
  const tasks = await tRes.json();
  if (!tasks || !tasks.length) return;

  // Cache clients we look up.
  const clientCache = {};
  async function getClient(id) {
    if (clientCache[id] !== undefined) return clientCache[id];
    const r = await fetch(`${env.SUPABASE_URL}/rest/v1/curator_clients?id=eq.${id}&select=*`, { headers: h });
    const arr = r.ok ? await r.json() : [];
    clientCache[id] = (arr && arr[0]) || null;
    return clientCache[id];
  }

  for (const task of tasks) {
    const milestones = Array.isArray(task.notify_days_before) ? task.notify_days_before : [];
    if (!milestones.length) continue;

    const due = new Date(task.due_date + 'T00:00:00');
    const daysLeft = Math.round((due.getTime() - today.getTime()) / 86400000);

    // Only fire when daysLeft matches a milestone exactly (or 0 = due today if listed).
    if (!milestones.includes(daysLeft)) continue;

    const client = await getClient(task.client_id);
    if (!client || client.status !== 'active' || !client.user_id || !client.email) continue;

    // Anti-duplication: skip if we've already logged this (task, milestone, due).
    const dueDateStr = task.due_date;
    const existsRes = await fetch(
      `${env.SUPABASE_URL}/rest/v1/curator_task_reminders?task_id=eq.${task.id}&days_before=eq.${daysLeft}&due_date=eq.${dueDateStr}&select=id`,
      { headers: h }
    );
    const existing = existsRes.ok ? await existsRes.json() : [];
    if (existing && existing.length) continue;

    const ok = await sendTaskReminderEmail(env, client, task, daysLeft);
    if (ok) {
      // Log it so we never resend.
      await fetch(`${env.SUPABASE_URL}/rest/v1/curator_task_reminders`, {
        method: 'POST',
        headers: { ...h, 'Content-Type': 'application/json', 'Prefer': 'return=minimal' },
        body: JSON.stringify({
          task_id: task.id, client_id: task.client_id,
          days_before: daysLeft, due_date: dueDateStr, channel: 'email',
        }),
      });
    }
  }
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get('Origin') || '';
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }

    if (url.pathname === '/health' && request.method === 'GET') {
      return json({ ok: true, service: 'curator-admin' }, 200, origin);
    }

    if (url.pathname === '/debug' && request.method === 'GET') {
      return json({
        ok: true,
        portal_url: env.PORTAL_URL || '(NOT SET)',
        from_email: env.FROM_EMAIL || '(NOT SET)',
        calendly_url: env.CALENDLY_URL || '(fallback default)',
        has_supabase_url: !!env.SUPABASE_URL,
        has_service_role: !!env.SUPABASE_SERVICE_ROLE_KEY,
        has_anon_key: !!env.SUPABASE_ANON_KEY,
        has_resend_key: !!env.RESEND_API_KEY,
      }, 200, origin);
    }

    if (url.pathname === '/invite-client' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleInviteClient(request, env, origin);
    }

    if (url.pathname === '/attach-login' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleAttachLogin(request, env, origin);
    }

    if (url.pathname === '/update-client-email' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleUpdateClientEmail(request, env, origin);
    }

    if (url.pathname === '/invite-advisor' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleInviteAdvisor(request, env, origin);
    }

    if (url.pathname === '/promote-client' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handlePromoteClient(request, env, origin);
    }

    if (url.pathname === '/schedule-deletion' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleScheduleDeletion(request, env, origin);
    }

    if (url.pathname === '/cancel-deletion' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleCancelDeletion(request, env, origin);
    }

    if (url.pathname === '/wipe-client' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleWipeClient(request, env, origin);
    }

    if (url.pathname === '/run-deletions' && request.method === 'POST') {
      return handleRunDeletions(request, env, origin);
    }

    if (url.pathname === '/update-lead' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleUpdateLead(request, env, origin);
    }

    if (url.pathname === '/notify-advisor' && request.method === 'POST') {
      return handleNotifyAdvisor(request, env, origin);
    }

    if (url.pathname === '/notify-task' && request.method === 'POST') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return json({ ok: false, error: 'Origin not allowed' }, 403, origin);
      }
      return handleNotifyTask(request, env, origin);
    }

    return json({ ok: false, error: 'Not found' }, 404, origin);
  },

  // Cron Trigger entrypoint. Configure in Cloudflare with a daily schedule
  // (e.g. "0 3 * * *"). Runs the due-deletion sweep with service role.
  async scheduled(event, env, ctx) {
    const nowIso = new Date().toISOString();
    const dueRes = await fetch(
      `${env.SUPABASE_URL}/rest/v1/curator_clients?status=eq.closing&deletion_scheduled_at=lte.${nowIso}&select=*`,
      { headers: { 'apikey': env.SUPABASE_SERVICE_ROLE_KEY, 'Authorization': `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` } }
    );
    if (!dueRes.ok) return;
    const due = await dueRes.json();
    for (const client of (due || [])) {
      try { await performWipe(env, client, 'cron'); }
      catch (err) { console.error('scheduled wipe error:', client.id, err && err.message); }
    }

    // Daily task-deadline reminders to active clients.
    try { await runTaskReminders(env); }
    catch (err) { console.error('task reminder sweep error:', err && err.message); }
  },
};
