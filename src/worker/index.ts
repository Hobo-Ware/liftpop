import { Hono } from 'hono';
import { createMiddleware } from 'hono/factory';
import { accountRoutes } from './account.ts';
import { createAuth } from './auth.ts';
import { backupRoutes } from './backup.ts';
import type { AppEnv } from './env.ts';
import { appResponse, retireWorkerResponse, route, siteResponse } from './site.ts';

const sessionMiddleware = createMiddleware<AppEnv>(async (c, next) => {
	const auth = createAuth(c.env);
	c.set('auth', auth);
	const result = await auth.api.getSession({ headers: c.req.raw.headers });
	c.set('user', result?.user ?? null);
	await next();
});

export const app = new Hono<AppEnv>();

app.use('/api/*', async (c, next) => {
	await next();
	c.header('cache-control', 'no-store');
});

app.use('/api/*', sessionMiddleware);

const SIGNUP_PATHS = new Set([
	'/api/auth/passkey/generate-register-options',
	'/api/auth/passkey/verify-registration'
]);

const EMAIL_CODE_PATHS = [
	'/api/auth/email-otp/',
	'/api/auth/sign-in/email-otp',
	'/api/auth/forget-password/'
];

app.use('/api/auth/*', async (c, next) => {
	if (EMAIL_CODE_PATHS.some((path) => c.req.path.startsWith(path))) {
		return c.json({ error: 'not_found' }, 404);
	}
	if (SIGNUP_PATHS.has(c.req.path)) {
		const key = c.req.header('cf-connecting-ip') ?? 'unknown';
		const { success } = await c.env.SIGNUP_LIMIT.limit({ key });
		if (!success) return c.json({ error: 'rate_limited' }, 429);
	}
	await next();
});

app.on(['GET', 'POST'], '/api/auth/*', (c) => c.var.auth.handler(c.req.raw));

app.route('/api/backup', backupRoutes);

app.route('/api/account', accountRoutes);

app.all('/api/*', (c) => c.json({ error: 'not_found' }, 404));

app.all('*', (c) => {
	const target = route(new URL(c.req.url));
	switch (target.kind) {
		case 'app':
			return appResponse(c.req.raw, c.env.ASSETS);
		case 'redirect':
			return c.redirect(target.location, 301);
		case 'retire-worker':
			return retireWorkerResponse();
		case 'site':
			return siteResponse(c.req.raw, target.upstream);
	}
});

export default app;
