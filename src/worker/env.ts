import type { Auth } from './auth.ts';

export interface Bindings {
	DB: D1Database;
	ASSETS: Fetcher;
	AUTH_URL: string;
	BETTER_AUTH_SECRET: string;
	SIGNUP_LIMIT: RateLimit;
	EMAIL?: Pick<SendEmail, 'send'>;
	EMAIL_FROM?: string;
	GOOGLE_CLIENT_ID?: string;
	GOOGLE_CLIENT_SECRET?: string;
	APPLE_CLIENT_ID?: string;
	APPLE_CLIENT_SECRET?: string;
}

type AuthSession = Auth['$Infer']['Session'];

export interface AppEnv {
	Bindings: Bindings;
	Variables: {
		auth: Auth;
		user: AuthSession['user'] | null;
		userId: string;
	};
}
