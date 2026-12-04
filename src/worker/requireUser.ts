import { createMiddleware } from 'hono/factory';
import type { AppEnv } from './env.ts';

export const requireUser = createMiddleware<AppEnv>(async (c, next) => {
	const user = c.var.user;
	if (!user) return c.json({ error: 'unauthorized' }, 401);
	c.set('userId', user.id);
	await next();
});
