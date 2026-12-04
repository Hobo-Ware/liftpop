import { eq } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/d1';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { AppEnv } from './env.ts';
import { requireUser } from './requireUser.ts';
import { backup, passkey, session, user } from './schema.ts';

export const MAX_BODY_BYTES = 1_500_000;

const isText = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

export function isEnvelope(value: unknown): value is { encrypted: boolean } {
	if (typeof value !== 'object' || value === null) return false;
	const e = value as Record<string, unknown>;
	if (e.v !== 1 || e.gzip !== true || !isText(e.data)) return false;
	if (e.encrypted === true) return isText(e.iv);
	return e.encrypted === false;
}

export const backupRoutes = new Hono<AppEnv>();

backupRoutes.use('*', requireUser);

backupRoutes.put(
	'/',
	bodyLimit({
		maxSize: MAX_BODY_BYTES,
		onError: (c) => c.json({ error: 'too_large' }, 413)
	}),
	async (c) => {
		const body = await c.req.text();
		let parsed: unknown;
		try {
			parsed = JSON.parse(body);
		} catch {
			return c.json({ error: 'invalid' }, 400);
		}
		if (!isEnvelope(parsed)) return c.json({ error: 'invalid' }, 400);
		const userId = c.var.userId;
		const row = {
			userId,
			body,
			encrypted: parsed.encrypted,
			size: new TextEncoder().encode(body).byteLength,
			updatedAt: new Date()
		};
		await drizzle(c.env.DB)
			.insert(backup)
			.values(row)
			.onConflictDoUpdate({ target: backup.userId, set: row });
		return c.json({ updatedAt: row.updatedAt.toISOString() });
	}
);

backupRoutes.get('/', async (c) => {
	const [row] = await drizzle(c.env.DB)
		.select()
		.from(backup)
		.where(eq(backup.userId, c.var.userId))
		.limit(1);
	if (!row) return c.json({ error: 'not_found' }, 404);
	return c.body(row.body, 200, {
		'content-type': 'application/json',
		'x-backup-updated-at': row.updatedAt.toISOString()
	});
});

backupRoutes.delete('/', async (c) => {
	const userId = c.var.userId;
	const db = drizzle(c.env.DB);
	await db.batch([
		db.delete(backup).where(eq(backup.userId, userId)),
		db.delete(passkey).where(eq(passkey.userId, userId)),
		db.delete(session).where(eq(session.userId, userId)),
		db.delete(user).where(eq(user.id, userId))
	]);
	return c.json({ deleted: true });
});
