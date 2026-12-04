const PLACEHOLDER_DOMAIN = 'users.brute.invalid';

export const placeholderEmail = (): string => `${crypto.randomUUID()}@${PLACEHOLDER_DOMAIN}`;

export const isPlaceholderEmail = (email: string): boolean =>
	email.toLowerCase().endsWith(`@${PLACEHOLDER_DOMAIN}`);
