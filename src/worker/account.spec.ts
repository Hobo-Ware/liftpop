import { readdirSync, readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { getPlatformProxy, type PlatformProxy } from 'wrangler';
import { consentPatch } from './account.ts';
import { createAuth } from './auth.ts';
import { createEmailSender } from './createEmailSender.ts';
import type { Bindings } from './env.ts';
import { createFakeEmail } from './fakeEmail.ts';
import { app } from './index.ts';
import { isPlaceholderEmail } from './placeholderEmail.ts';

let proxy: PlatformProxy<Bindings>;
let env: Bindings;
const fake = createFakeEmail();

async function sign(value: string, secret: string): Promise<string> {
	const key = await crypto.subtle.importKey(
		'raw',
		new TextEncoder().encode(secret),
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);
	const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(value));
	const signature = btoa(String.fromCharCode(...new Uint8Array(mac)));
	return encodeURIComponent(`${value}.${signature}`);
}

type Person = { id: string; headers: Record<string, string> };

async function signedIn(): Promise<Person> {
	const context = await createAuth(env).$context;
	const created = await context.internalAdapter.createUser(
		{
			email: `${crypto.randomUUID()}@users.brute.invalid`,
			name: 'BRUTE',
			emailVerified: false
		},
		{ method: 'passkey' }
	);
	const made = await context.internalAdapter.createSession(created.id);
	const cookie = await sign(made.token, env.BETTER_AUTH_SECRET);
	return { id: created.id, headers: { cookie: `better-auth.session_token=${cookie}` } };
}

const address = () => `${crypto.randomUUID()}@example.com`;

function call(
	method: string,
	path: string,
	{
		headers = {},
		body,
		on = env
	}: { headers?: Record<string, string>; body?: unknown; on?: Bindings } = {}
) {
	return app.request(
		`/api/account/${path}`,
		{
			method,
			headers: {
				...headers,
				...(body === undefined ? {} : { 'content-type': 'application/json' })
			},
			body: body === undefined ? undefined : JSON.stringify(body)
		},
		on
	);
}

function lastCode(to: string): string {
	const mail = fake.sent.filter((m) => m.to === to).at(-1);
	const code = mail?.text.match(/\b(\d{6})\b/)?.[1];
	if (!code) throw new Error(`no code was sent to ${to}`);
	return code;
}

const mailCount = (to: string) => fake.sent.filter((m) => m.to === to).length;

async function verifyEmail(person: Person, email: string) {
	expect((await call('POST', 'email', { headers: person.headers, body: { email } })).status).toBe(
		202
	);
	return call('POST', 'email/verify', {
		headers: person.headers,
		body: { email, code: lastCode(email) }
	});
}

async function withEmail(opts: { recovery: boolean; news?: boolean }) {
	const person = await signedIn();
	const email = address();
	expect((await verifyEmail(person, email)).status).toBe(200);
	const res = await call('PATCH', 'email/consent', {
		headers: person.headers,
		body: { recoveryOptIn: opts.recovery, newsOptIn: opts.news ?? false }
	});
	expect(res.status).toBe(200);
	return { person, email };
}

async function userRow(id: string) {
	return env.DB.prepare('SELECT * FROM user WHERE id = ?')
		.bind(id)
		.first<Record<string, unknown>>();
}

beforeAll(async () => {
	proxy = await getPlatformProxy<Bindings>({ persist: false });
	env = {
		...proxy.env,
		AUTH_URL: 'http://localhost:8788',
		BETTER_AUTH_SECRET: 'unit-test-secret-that-is-long-enough-for-hmac',
		SIGNUP_LIMIT: { limit: () => Promise.resolve({ success: true }) },
		EMAIL: fake.binding,
		EMAIL_FROM: 'noreply@example.com'
	};
	const files = readdirSync('migrations')
		.filter((f) => f.endsWith('.sql'))
		.sort();
	for (const file of files) {
		const statements = readFileSync(`migrations/${file}`, 'utf8').split('--> statement-breakpoint');
		for (const statement of statements) await env.DB.prepare(statement).run();
	}
});

afterAll(async () => {
	await proxy.dispose();
});

describe('account email routes without a session', () => {
	it('answer 401 on every route that needs one', async () => {
		const routes: [string, string, unknown?][] = [
			['GET', 'email'],
			['POST', 'email', { email: address() }],
			['POST', 'email/verify', { email: address(), code: '123456' }],
			['PATCH', 'email/consent', { recoveryOptIn: true }],
			['DELETE', 'email']
		];
		for (const [method, path, body] of routes) {
			expect((await call(method, path, { body })).status).toBe(401);
		}
	});
});

describe('GET /api/account/email', () => {
	it('reports no email while the stored one is a placeholder', async () => {
		const { id, headers } = await signedIn();
		expect(isPlaceholderEmail(String((await userRow(id))?.email))).toBe(true);
		const res = await call('GET', 'email', { headers });
		expect(res.status).toBe(200);
		expect(await res.json()).toEqual({
			email: null,
			verified: false,
			recoveryOptIn: false,
			newsOptIn: false
		});
	});
});

describe('an address that is stored but not verified', () => {
	it('is reported as no email', async () => {
		const { person } = await withEmail({ recovery: true });
		await env.DB.prepare('UPDATE user SET email_verified = 0 WHERE id = ?').bind(person.id).run();
		expect(await (await call('GET', 'email', { headers: person.headers })).json()).toEqual({
			email: null,
			verified: false,
			recoveryOptIn: false,
			newsOptIn: false
		});
		const res = await call('PATCH', 'email/consent', {
			headers: person.headers,
			body: { newsOptIn: true }
		});
		expect(res.status).toBe(409);
	});
});

describe('POST /api/account/email', () => {
	it('sends nothing and answers 202 for the address already verified on the account', async () => {
		const { person, email } = await withEmail({ recovery: false });
		const before = mailCount(email);
		const res = await call('POST', 'email', { headers: person.headers, body: { email } });
		expect(res.status).toBe(202);
		expect(mailCount(email)).toBe(before);
	});

	it('sends a six digit code and leaves the stored email alone', async () => {
		const person = await signedIn();
		const email = address();
		const res = await call('POST', 'email', { headers: person.headers, body: { email } });
		expect(res.status).toBe(202);
		expect(lastCode(email)).toMatch(/^\d{6}$/);
		expect(fake.sent.at(-1)?.from).toBe('noreply@example.com');
		expect(isPlaceholderEmail(String((await userRow(person.id))?.email))).toBe(true);
		const state = await (await call('GET', 'email', { headers: person.headers })).json();
		expect(state).toMatchObject({ email: null, verified: false });
	});

	it('rejects an address that is malformed or a placeholder', async () => {
		const { headers } = await signedIn();
		for (const email of ['nope', '', 42, 'a@b', `${crypto.randomUUID()}@users.brute.invalid`]) {
			const res = await call('POST', 'email', { headers, body: { email } });
			expect(res.status).toBe(400);
		}
		expect(fake.sent.some((m) => m.to.endsWith('@users.brute.invalid'))).toBe(false);
	});

	it('answers 503 when no sender is configured', async () => {
		const { headers } = await signedIn();
		const bare = { ...env, EMAIL: undefined };
		const res = await call('POST', 'email', { headers, body: { email: address() }, on: bare });
		expect(res.status).toBe(503);
	});

	it('answers 429 when the limiter says no and sends nothing', async () => {
		const { headers } = await signedIn();
		const email = address();
		const limited = { ...env, SIGNUP_LIMIT: { limit: () => Promise.resolve({ success: false }) } };
		const res = await call('POST', 'email', { headers, body: { email }, on: limited });
		expect(res.status).toBe(429);
		expect(mailCount(email)).toBe(0);
	});

	it('limits per address as well as per client', async () => {
		const { headers } = await signedIn();
		const email = address();
		const keys: string[] = [];
		const spy = {
			...env,
			SIGNUP_LIMIT: {
				limit: ({ key }: { key: string }) => {
					keys.push(key);
					return Promise.resolve({ success: true });
				}
			}
		};
		await call('POST', 'email', {
			headers: { ...headers, 'cf-connecting-ip': '203.0.113.9' },
			body: { email },
			on: spy
		});
		expect(keys).toEqual(['email-code:ip:203.0.113.9', `email-code:email:${email}`]);
	});

	it('sends nothing for an address another account already holds, and still answers 202', async () => {
		const owner = await signedIn();
		const taken = address();
		expect((await verifyEmail(owner, taken)).status).toBe(200);
		const before = mailCount(taken);
		const other = await signedIn();
		const res = await call('POST', 'email', { headers: other.headers, body: { email: taken } });
		expect(res.status).toBe(202);
		expect(mailCount(taken)).toBe(before);
	});
});

describe('POST /api/account/email/verify', () => {
	it('stores the real address, marks it verified and keeps both opt-ins off', async () => {
		const person = await signedIn();
		const email = address();
		const res = await verifyEmail(person, email);
		expect(res.status).toBe(200);
		expect(await res.json()).toEqual({
			email,
			verified: true,
			recoveryOptIn: false,
			newsOptIn: false
		});
		const row = await userRow(person.id);
		expect(row).toMatchObject({ email, email_verified: 1, recovery_opt_in: 0, news_opt_in: 0 });
	});

	it('answers 400 on a wrong code and leaves the stored email alone', async () => {
		const person = await signedIn();
		const email = address();
		await call('POST', 'email', { headers: person.headers, body: { email } });
		const wrong = lastCode(email) === '000000' ? '000001' : '000000';
		const res = await call('POST', 'email/verify', {
			headers: person.headers,
			body: { email, code: wrong }
		});
		expect(res.status).toBe(400);
		expect(isPlaceholderEmail(String((await userRow(person.id))?.email))).toBe(true);
	});

	it('answers 400 on malformed input', async () => {
		const { headers } = await signedIn();
		for (const body of [
			{},
			{ email: address() },
			{ email: address(), code: 'abc' },
			{ code: '123456' }
		]) {
			expect((await call('POST', 'email/verify', { headers, body })).status).toBe(400);
		}
	});

	it('locks the code after three wrong guesses', async () => {
		const person = await signedIn();
		const email = address();
		await call('POST', 'email', { headers: person.headers, body: { email } });
		const right = lastCode(email);
		const wrong = right === '000000' ? '000001' : '000000';
		for (let i = 0; i < 3; i++) {
			await call('POST', 'email/verify', { headers: person.headers, body: { email, code: wrong } });
		}
		const res = await call('POST', 'email/verify', {
			headers: person.headers,
			body: { email, code: right }
		});
		expect(res.status).toBe(400);
		expect(isPlaceholderEmail(String((await userRow(person.id))?.email))).toBe(true);
	});

	it('answers 400 on an expired code', async () => {
		const person = await signedIn();
		const email = address();
		await call('POST', 'email', { headers: person.headers, body: { email } });
		await env.DB.prepare('UPDATE verification SET expires_at = ? WHERE identifier LIKE ?')
			.bind(Date.now() - 1000, `%${email}`)
			.run();
		const res = await call('POST', 'email/verify', {
			headers: person.headers,
			body: { email, code: lastCode(email) }
		});
		expect(res.status).toBe(400);
	});

	it('does not accept a code that was sent to a different address', async () => {
		const person = await signedIn();
		const first = address();
		await call('POST', 'email', { headers: person.headers, body: { email: first } });
		const res = await call('POST', 'email/verify', {
			headers: person.headers,
			body: { email: address(), code: lastCode(first) }
		});
		expect(res.status).toBe(400);
	});

	it('does not let a second account use the code', async () => {
		const person = await signedIn();
		const thief = await signedIn();
		const email = address();
		await call('POST', 'email', { headers: person.headers, body: { email } });
		const res = await call('POST', 'email/verify', {
			headers: thief.headers,
			body: { email, code: lastCode(email) }
		});
		expect(res.status).toBe(400);
	});

	it('clears both opt-ins when the address changes', async () => {
		const { person } = await withEmail({ recovery: true, news: true });
		const res = await verifyEmail(person, address());
		expect(await res.json()).toMatchObject({
			verified: true,
			recoveryOptIn: false,
			newsOptIn: false
		});
		expect(await userRow(person.id)).toMatchObject({ recovery_opt_in: 0, news_opt_in: 0 });
	});
});

describe('PATCH /api/account/email/consent', () => {
	it('answers 409 without a verified email', async () => {
		const { headers } = await signedIn();
		const res = await call('PATCH', 'email/consent', { headers, body: { recoveryOptIn: true } });
		expect(res.status).toBe(409);
	});

	it('sets each opt-in on its own and stamps only the one that changed', async () => {
		const person = await signedIn();
		await verifyEmail(person, address());
		const first = await call('PATCH', 'email/consent', {
			headers: person.headers,
			body: { recoveryOptIn: true }
		});
		expect(await first.json()).toMatchObject({ recoveryOptIn: true, newsOptIn: false });
		const row = await userRow(person.id);
		expect(row?.recovery_opt_in_changed_at).toEqual(expect.any(Number));
		expect(row?.news_opt_in_changed_at).toBeNull();

		const second = await call('PATCH', 'email/consent', {
			headers: person.headers,
			body: { newsOptIn: true }
		});
		expect(await second.json()).toMatchObject({ recoveryOptIn: true, newsOptIn: true });
	});

	it('leaves the timestamp alone when the value does not change', async () => {
		const { person } = await withEmail({ recovery: true });
		const before = (await userRow(person.id))?.recovery_opt_in_changed_at;
		await call('PATCH', 'email/consent', {
			headers: person.headers,
			body: { recoveryOptIn: true }
		});
		expect((await userRow(person.id))?.recovery_opt_in_changed_at).toBe(before);
	});

	it('answers 400 on a value that is not a boolean', async () => {
		const { person } = await withEmail({ recovery: false });
		for (const body of [{ recoveryOptIn: 'yes' }, { newsOptIn: 1 }]) {
			const res = await call('PATCH', 'email/consent', { headers: person.headers, body });
			expect(res.status).toBe(400);
		}
	});
});

describe('DELETE /api/account/email', () => {
	it('puts a placeholder back and clears both opt-ins in the same write', async () => {
		const { person } = await withEmail({ recovery: true, news: true });
		expect(await userRow(person.id)).toMatchObject({ recovery_opt_in: 1, news_opt_in: 1 });
		const res = await call('DELETE', 'email', { headers: person.headers });
		expect(res.status).toBe(200);
		expect(await res.json()).toEqual({
			email: null,
			verified: false,
			recoveryOptIn: false,
			newsOptIn: false
		});
		const row = await userRow(person.id);
		expect(isPlaceholderEmail(String(row?.email))).toBe(true);
		expect(row).toMatchObject({ email_verified: 0, recovery_opt_in: 0, news_opt_in: 0 });
		expect(row?.recovery_opt_in_changed_at).toEqual(expect.any(Number));
		expect(row?.news_opt_in_changed_at).toEqual(expect.any(Number));
	});

	it('frees the address for another account', async () => {
		const { person, email } = await withEmail({ recovery: false });
		await call('DELETE', 'email', { headers: person.headers });
		const other = await signedIn();
		expect((await verifyEmail(other, email)).status).toBe(200);
	});

	it('works when there was no email to delete', async () => {
		const { headers } = await signedIn();
		const res = await call('DELETE', 'email', { headers });
		expect(res.status).toBe(200);
		expect(await res.json()).toMatchObject({ email: null, verified: false });
	});
});

describe('email recovery', () => {
	it('answers an unknown address exactly like a known one and sends nothing for it', async () => {
		const { email } = await withEmail({ recovery: true });
		const unknown = address();
		const sentBefore = mailCount(email);
		const known = await call('POST', 'recovery', { body: { email } });
		const missing = await call('POST', 'recovery', { body: { email: unknown } });
		expect(known.status).toBe(202);
		expect(missing.status).toBe(202);
		expect(await missing.text()).toBe(await known.text());
		expect([...known.headers.entries()].map(([k]) => k)).toEqual(
			[...missing.headers.entries()].map(([k]) => k)
		);
		expect(mailCount(email)).toBe(sentBefore + 1);
		expect(mailCount(unknown)).toBe(0);
	});

	it('sends nothing, and answers the same, when the recovery box was never ticked', async () => {
		const { email } = await withEmail({ recovery: false, news: true });
		const before = mailCount(email);
		const res = await call('POST', 'recovery', { body: { email } });
		expect(res.status).toBe(202);
		expect(mailCount(email)).toBe(before);
	});

	it('sends nothing after the recovery box is unticked', async () => {
		const { person, email } = await withEmail({ recovery: true });
		await call('PATCH', 'email/consent', {
			headers: person.headers,
			body: { recoveryOptIn: false }
		});
		const before = mailCount(email);
		expect((await call('POST', 'recovery', { body: { email } })).status).toBe(202);
		expect(mailCount(email)).toBe(before);
	});

	it('answers 202 on malformed input', async () => {
		for (const body of [{}, { email: 'nope' }, { email: 7 }]) {
			expect((await call('POST', 'recovery', { body })).status).toBe(202);
		}
	});

	it('answers 503 when no sender is configured, whether or not the address is known', async () => {
		const { email } = await withEmail({ recovery: true });
		const bare = { ...env, EMAIL: undefined };
		for (const candidate of [email, address()]) {
			const res = await call('POST', 'recovery', { body: { email: candidate }, on: bare });
			expect(res.status).toBe(503);
		}
	});

	it('answers 429 when the limiter says no and sends nothing', async () => {
		const { email } = await withEmail({ recovery: true });
		const before = mailCount(email);
		const limited = { ...env, SIGNUP_LIMIT: { limit: () => Promise.resolve({ success: false }) } };
		const res = await call('POST', 'recovery', { body: { email }, on: limited });
		expect(res.status).toBe(429);
		expect(mailCount(email)).toBe(before);
	});

	it('signs the person in with the right code', async () => {
		const { person, email } = await withEmail({ recovery: true });
		await call('POST', 'recovery', { body: { email } });
		const res = await call('POST', 'recovery/verify', { body: { email, code: lastCode(email) } });
		expect(res.status).toBe(200);
		const cookie = res.headers
			.getSetCookie()
			.find((c) => c.startsWith('better-auth.session_token='));
		expect(cookie).toBeDefined();
		const headers = { cookie: String(cookie).split(';')[0] };
		const state = await call('GET', 'email', { headers });
		expect(state.status).toBe(200);
		expect(await state.json()).toMatchObject({ email, verified: true, recoveryOptIn: true });
		const sessions = await env.DB.prepare('SELECT COUNT(*) AS n FROM session WHERE user_id = ?')
			.bind(person.id)
			.first<{ n: number }>();
		expect(sessions?.n).toBe(2);
	});

	it('answers 400 on a wrong code and sets no cookie', async () => {
		const { email } = await withEmail({ recovery: true });
		await call('POST', 'recovery', { body: { email } });
		const wrong = lastCode(email) === '000000' ? '000001' : '000000';
		const res = await call('POST', 'recovery/verify', { body: { email, code: wrong } });
		expect(res.status).toBe(400);
		expect(res.headers.getSetCookie()).toEqual([]);
	});

	it('answers 400 for an unknown address', async () => {
		const res = await call('POST', 'recovery/verify', {
			body: { email: address(), code: '123456' }
		});
		expect(res.status).toBe(400);
		expect(res.headers.getSetCookie()).toEqual([]);
	});

	it('answers 400 for a valid code once the recovery box is unticked', async () => {
		const { person, email } = await withEmail({ recovery: true });
		await call('POST', 'recovery', { body: { email } });
		const code = lastCode(email);
		await call('PATCH', 'email/consent', {
			headers: person.headers,
			body: { recoveryOptIn: false }
		});
		const res = await call('POST', 'recovery/verify', { body: { email, code } });
		expect(res.status).toBe(400);
		expect(res.headers.getSetCookie()).toEqual([]);
	});

	it('does not accept a signup code as a recovery code', async () => {
		const person = await signedIn();
		const email = address();
		await call('POST', 'email', { headers: person.headers, body: { email } });
		const res = await call('POST', 'recovery/verify', { body: { email, code: lastCode(email) } });
		expect(res.status).toBe(400);
	});

	it('answers 400 on malformed input', async () => {
		for (const body of [{}, { email: address() }, { email: address(), code: '12' }]) {
			expect((await call('POST', 'recovery/verify', { body })).status).toBe(400);
		}
	});
});

describe('the email code endpoints of the auth library', () => {
	it('stay closed to the outside', async () => {
		for (const path of [
			'/api/auth/email-otp/send-verification-otp',
			'/api/auth/sign-in/email-otp',
			'/api/auth/email-otp/request-email-change',
			'/api/auth/forget-password/email-otp'
		]) {
			const res = await app.request(
				path,
				{
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ email: address(), type: 'sign-in', otp: '123456' })
				},
				env
			);
			expect(res.status).toBe(404);
		}
	});
});

describe('Google and Apple sign-in', () => {
	const providerIds = async (bindings: Bindings) =>
		(await createAuth(bindings).$context).socialProviders.map((p) => p.id).sort();

	it('are absent without keys', async () => {
		expect(await providerIds({ ...env })).toEqual([]);
	});

	it('switch on only when both keys of a provider are set', async () => {
		expect(await providerIds({ ...env, GOOGLE_CLIENT_ID: 'id' })).toEqual([]);
		expect(await providerIds({ ...env, APPLE_CLIENT_SECRET: 'secret' })).toEqual([]);
		expect(
			await providerIds({ ...env, GOOGLE_CLIENT_ID: 'id', GOOGLE_CLIENT_SECRET: 'secret' })
		).toEqual(['google']);
		expect(
			await providerIds({
				...env,
				GOOGLE_CLIENT_ID: 'id',
				GOOGLE_CLIENT_SECRET: 'secret',
				APPLE_CLIENT_ID: 'id',
				APPLE_CLIENT_SECRET: 'secret'
			})
		).toEqual(['apple', 'google']);
	});

	it('let a signed-in passkey user link a different address', async () => {
		const linked = {
			...env,
			GOOGLE_CLIENT_ID: 'id',
			GOOGLE_CLIENT_SECRET: 'secret'
		};
		const context = await createAuth(linked).$context;
		expect(context.options.account?.accountLinking).toMatchObject({
			enabled: true,
			allowDifferentEmails: true
		});
	});
});

describe('createEmailSender', () => {
	it('is null without the binding or the from address', () => {
		expect(createEmailSender({})).toBeNull();
		expect(createEmailSender({ EMAIL: fake.binding })).toBeNull();
		expect(createEmailSender({ EMAIL_FROM: 'noreply@example.com' })).toBeNull();
	});

	it('hands one message to the binding', async () => {
		const send = createEmailSender({ EMAIL: fake.binding, EMAIL_FROM: 'noreply@example.com' });
		const to = address();
		await send?.({ to, subject: 'Hello', text: 'Body' });
		expect(fake.sent.at(-1)).toEqual({
			to,
			from: 'noreply@example.com',
			subject: 'Hello',
			text: 'Body'
		});
	});
});

describe('consentPatch', () => {
	const now = new Date(5000);
	const off = { recoveryOptIn: false, newsOptIn: false };

	it('changes and stamps only what differs', () => {
		expect(consentPatch({ current: off, next: { newsOptIn: true }, now })).toEqual({
			newsOptIn: true,
			newsOptInChangedAt: now
		});
		expect(consentPatch({ current: off, next: { recoveryOptIn: false }, now })).toEqual({});
		expect(consentPatch({ current: off, next: {}, now })).toEqual({});
	});
});
