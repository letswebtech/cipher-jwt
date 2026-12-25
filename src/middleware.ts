import { verifyAsync } from './jwt';

export interface JwtMiddlewareOptions {
  secret?: any;
  keyResolver?: (kid?: string) => any;
  algorithms?: string[];
  [key: string]: any;
}

export function expressJwt(options: JwtMiddlewareOptions = {}) {
  return async function (req: any, res: any, next: any) {
    try {
      const auth = req.headers && req.headers.authorization;
      if (!auth) throw new Error('No authorization header');
      const parts = String(auth).split(' ');
      if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') throw new Error('Bad authorization header');
      const token = parts[1];
      const payload = await verifyAsync(token, options.secret, { ...options });
      req.user = payload;
      (req as any).jwtToken = token;
      next();
    } catch (err) {
      if (res && typeof res.status === 'function') {
        res.status(401).json({ message: (err as any)?.message || 'Unauthorized' });
      } else {
        next(err);
      }
    }
  };
}
