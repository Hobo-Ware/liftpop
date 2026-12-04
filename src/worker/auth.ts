import { passkey } from '@better-auth/passkey';
import { betterAuth } from 'better-auth';
import { drizzleAdapter } from 'better-auth/adapters/drizzle';
import { emailOTP } from 'better-auth/plugins/email-otp';
import { drizzle } from 'drizzle-orm/d1';
import { createEmailSender } from './createEmailSender.ts';
import type { Bindings } from './env.ts';
import { placeholderEmail } from './placeholderEmail.ts';
import * as schema from './schema.ts';

const YEAR_SECONDS = 365 * 24 * 60 * 60;
const DAY_SECONDS = 24 * 60 * 60;

const instances = new WeakMap<Bindings, Auth>();

const socialProviders = (env: Bindings) => ({
	...(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET
		? {
				google: {
					clientId: env.GOOGLE_CLIENT_ID,
					clientSecret: env.GOOGLE_CLIENT_SECRET,
					prompt: 'select_account' as const
				}
			}
		: {}),
	...(env.APPLE_CLIENT_ID && env.APPLE_CLIENT_SECRET
		? {
				apple: {
					clientId: env.APPLE_CLIENT_ID,
					clientSecret: env.APPLE_CLIENT_SECRET
				}
			}
		: {})
});

const codeSubject = (type: string): string | null => {
	switch (type) {
		case 'change-email':
			return 'Verify your email for BRUTE';
		case 'sign-in':
			return 'Your BRUTE recovery code';
		default:
			return null;
	}
};

const build = (env: Bindings) => {
	const url = new URL(env.AUTH_URL);
	return betterAuth({
		baseURL: env.AUTH_URL,
		secret: env.BETTER_AUTH_SECRET,
		database: drizzleAdapter(drizzle(env.DB, { schema }), { provider: 'sqlite', schema }),
		emailAndPassword: { enabled: false },
		socialProviders: socialProviders(env),
		account: { accountLinking: { enabled: true, allowDifferentEmails: true } },
		trustedOrigins: ['https://appleid.apple.com'],
		user: {
			additionalFields: {
				recoveryOptIn: { type: 'boolean', required: false, defaultValue: false, input: false },
				recoveryOptInChangedAt: { type: 'date', required: false, input: false },
				newsOptIn: { type: 'boolean', required: false, defaultValue: false, input: false },
				newsOptInChangedAt: { type: 'date', required: false, input: false }
			}
		},
		session: { expiresIn: YEAR_SECONDS, updateAge: DAY_SECONDS },
		advanced: { ipAddress: { ipAddressHeaders: ['cf-connecting-ip'] } },
		plugins: [
			passkey({
				rpID: url.hostname,
				rpName: 'BRUTE',
				origin: url.origin,
				registration: {
					requireSession: false,
					resolveUser: () => ({ id: crypto.randomUUID(), name: 'BRUTE' }),
					afterVerification: async ({ ctx }) => {
						const created = await ctx.context.internalAdapter.createUser(
							{
								email: placeholderEmail(),
								name: 'BRUTE',
								emailVerified: false
							},
							{ method: 'passkey' }
						);
						return { userId: created.id };
					}
				}
			}),
			emailOTP({
				disableSignUp: true,
				storeOTP: 'hashed',
				changeEmail: { enabled: true },
				sendVerificationOTP: async ({ email, otp, type }) => {
					const subject = codeSubject(type);
					if (!subject) return;
					const send = createEmailSender(env);
					if (!send) throw new Error('email sender is not configured');
					await send({
						to: email,
						subject,
						text: `Your BRUTE code is ${otp}. It expires in 5 minutes. If you did not ask for it, ignore this email.`
					});
				}
			})
		]
	});
};

export type Auth = ReturnType<typeof build>;

export const createAuth = (env: Bindings): Auth => {
	const existing = instances.get(env);
	if (existing) return existing;
	const auth = build(env);
	instances.set(env, auth);
	return auth;
};
