import { APIError } from 'better-auth/api';
import { eq } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/d1';
import { Hono, type Context } from 'hono';
import { createEmailSender } from './createEmailSender.ts';
import type { AppEnv } from './env.ts';
import { isPlaceholderEmail, placeholderEmail } from './placeholderEmail.ts';
import { requireUser } from './requireUser.ts';
import { user } from './schema.ts';

type UserRow = typeof user.$inferSelect;
type Consent = Pick<UserRow, 'recoveryOptIn' | 'newsOptIn'>;

const MAX_EMAIL_LENGTH = 254;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CODE_PATTERN = /^\d{6}$/;

const parseEmail = (value: unknown): string | null => {
	if (typeof value !== 'string') return null;
	const email = value.trim().toLowerCase();
	if (email.length > MAX_EMAIL_LENGTH || !EMAIL_PATTERN.test(email)) return null;
	return isPlaceholderEmail(email) ? null : email;
};

const parseCode = (value: unknown): string | null =>
	typeof value === 'string' && CODE_PATTERN.test(value) ? value : null;

const isOptionalBoolean = (value: unknown): value is boolean | undefined =>
	value === undefined || typeof value === 'boolean';

const hasRealEmail = (row: UserRow): boolean => row.emailVerified && !isPlaceholderEmail(row.email);

export const emailState = (row: UserRow) => {
	const real = hasRealEmail(row);
	return {
		email: real ? row.email : null,
		verified: real,
		recoveryOptIn: real && row.recoveryOptIn,
		newsOptIn: real && row.newsOptIn
	};
};

export const consentPatch = ({
	current,
	next,
	now
}: {
	current: Consent;
	next: Partial<Consent>;
	now: Date;
}) => {
	const recovery = next.recoveryOptIn;
	const news = next.newsOptIn;
	return {
		...(recovery !== undefined && recovery !== current.recoveryOptIn
			? { recoveryOptIn: recovery, recoveryOptInChangedAt: now }
			: {}),
		...(news !== undefined && news !== current.newsOptIn
			? { newsOptIn: news, newsOptInChangedAt: now }
			: {})
	};
};

const readBody = async (c: Context<AppEnv>): Promise<Record<string, unknown>> => {
	const body: unknown = await c.req.json().catch(() => null);
	return typeof body === 'object' && body !== null && !Array.isArray(body)
		? (body as Record<string, unknown>)
		: {};
};

const withinLimit = async (c: Context<AppEnv>, scope: string, address: string | null) => {
	const ip = c.req.header('cf-connecting-ip') ?? 'unknown';
	const keys = address ? [`${scope}:ip:${ip}`, `${scope}:email:${address}`] : [`${scope}:ip:${ip}`];
	for (const key of keys) {
		const { success } = await c.env.SIGNUP_LIMIT.limit({ key });
		if (!success) return false;
	}
	return true;
};

const loadUser = async (c: Context<AppEnv>, id: string): Promise<UserRow | null> => {
	const [row] = await drizzle(c.env.DB).select().from(user).where(eq(user.id, id)).limit(1);
	return row ?? null;
};

const findRecoverable = async (c: Context<AppEnv>, email: string): Promise<UserRow | null> => {
	const [row] = await drizzle(c.env.DB).select().from(user).where(eq(user.email, email)).limit(1);
	return row && hasRealEmail(row) && row.recoveryOptIn ? row : null;
};

const writeUser = (c: Context<AppEnv>, id: string, patch: Partial<typeof user.$inferInsert>) =>
	drizzle(c.env.DB)
		.update(user)
		.set({ ...patch, updatedAt: new Date() })
		.where(eq(user.id, id));

const accountState = async (c: Context<AppEnv>) => {
	const row = await loadUser(c, c.var.userId);
	return row ? emailState(row) : null;
};

export const accountRoutes = new Hono<AppEnv>();

accountRoutes.use('/email', requireUser);
accountRoutes.use('/email/*', requireUser);

accountRoutes.get('/email', async (c) => {
	const state = await accountState(c);
	if (!state) return c.json({ error: 'unauthorized' }, 401);
	return c.json(state);
});

accountRoutes.post('/email', async (c) => {
	const email = parseEmail((await readBody(c)).email);
	if (!email) return c.json({ error: 'invalid_email' }, 400);
	if (!createEmailSender(c.env)) return c.json({ error: 'email_unavailable' }, 503);
	if (!(await withinLimit(c, 'email-code', email))) return c.json({ error: 'rate_limited' }, 429);
	const row = await loadUser(c, c.var.userId);
	if (!row) return c.json({ error: 'unauthorized' }, 401);
	if (hasRealEmail(row) && row.email === email) return c.json({ sent: true }, 202);
	try {
		await c.var.auth.api.requestEmailChangeEmailOTP({
			headers: c.req.raw.headers,
			body: { newEmail: email }
		});
	} catch (error) {
		if (error instanceof APIError) return c.json({ error: 'invalid_email' }, 400);
		throw error;
	}
	return c.json({ sent: true }, 202);
});

accountRoutes.post('/email/verify', async (c) => {
	const body = await readBody(c);
	const email = parseEmail(body.email);
	const code = parseCode(body.code);
	if (!email || !code) return c.json({ error: 'invalid_code' }, 400);
	if (!(await withinLimit(c, 'email-verify', email))) return c.json({ error: 'rate_limited' }, 429);
	try {
		await c.var.auth.api.changeEmailEmailOTP({
			headers: c.req.raw.headers,
			body: { newEmail: email, otp: code }
		});
	} catch (error) {
		if (error instanceof APIError) return c.json({ error: 'invalid_code' }, 400);
		throw error;
	}
	const row = await loadUser(c, c.var.userId);
	if (!row) return c.json({ error: 'unauthorized' }, 401);
	await writeUser(
		c,
		row.id,
		consentPatch({
			current: row,
			next: { recoveryOptIn: false, newsOptIn: false },
			now: new Date()
		})
	);
	return c.json(await accountState(c));
});

accountRoutes.patch('/email/consent', async (c) => {
	const body = await readBody(c);
	const { recoveryOptIn, newsOptIn } = body;
	if (!isOptionalBoolean(recoveryOptIn) || !isOptionalBoolean(newsOptIn)) {
		return c.json({ error: 'invalid' }, 400);
	}
	const row = await loadUser(c, c.var.userId);
	if (!row) return c.json({ error: 'unauthorized' }, 401);
	if (!hasRealEmail(row)) return c.json({ error: 'no_verified_email' }, 409);
	await writeUser(
		c,
		row.id,
		consentPatch({ current: row, next: { recoveryOptIn, newsOptIn }, now: new Date() })
	);
	return c.json(await accountState(c));
});

accountRoutes.delete('/email', async (c) => {
	const row = await loadUser(c, c.var.userId);
	if (!row) return c.json({ error: 'unauthorized' }, 401);
	await writeUser(c, row.id, {
		email: placeholderEmail(),
		emailVerified: false,
		...consentPatch({
			current: row,
			next: { recoveryOptIn: false, newsOptIn: false },
			now: new Date()
		})
	});
	return c.json(await accountState(c));
});

accountRoutes.post('/recovery', async (c) => {
	const email = parseEmail((await readBody(c)).email);
	if (!createEmailSender(c.env)) return c.json({ error: 'email_unavailable' }, 503);
	if (!(await withinLimit(c, 'recovery-code', email)))
		return c.json({ error: 'rate_limited' }, 429);
	if (email && (await findRecoverable(c, email))) {
		await c.var.auth.api
			.sendVerificationOTP({ body: { email, type: 'sign-in' } })
			.catch((error: unknown) => console.error('recovery code not sent', error));
	}
	return c.json({ sent: true }, 202);
});

accountRoutes.post('/recovery/verify', async (c) => {
	const body = await readBody(c);
	const email = parseEmail(body.email);
	const code = parseCode(body.code);
	if (!email || !code) return c.json({ error: 'invalid_code' }, 400);
	if (!(await withinLimit(c, 'recovery-verify', email)))
		return c.json({ error: 'rate_limited' }, 429);
	const row = await findRecoverable(c, email);
	if (!row) return c.json({ error: 'invalid_code' }, 400);
	try {
		const { headers } = await c.var.auth.api.signInEmailOTP({
			headers: c.req.raw.headers,
			body: { email, otp: code },
			returnHeaders: true
		});
		for (const cookie of headers.getSetCookie()) c.header('set-cookie', cookie, { append: true });
	} catch (error) {
		if (error instanceof APIError) return c.json({ error: 'invalid_code' }, 400);
		throw error;
	}
	return c.json(emailState(row));
});
