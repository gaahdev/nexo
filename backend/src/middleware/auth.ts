import { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { env } from '../config/env';
import { AdminModel, DeviceModel, SessionModel, UserModel } from '../database/models';

export interface AuthenticatedUserContext {
  userId: string;
  nexoId: string;
  deviceId: string;
  sessionId: string;
}

export interface AuthenticatedAdminContext {
  adminId: string;
  username: string;
  role: 'superadmin' | 'moderator';
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthenticatedUserContext;
      adminAuth?: AuthenticatedAdminContext;
    }
  }
}

export interface AccessTokenPayload {
  sub: string;
  nexoId: string;
  deviceId: string;
  sid: string;
  type: 'user_access';
}

export interface AdminTokenPayload {
  sub: string;
  username: string;
  role: 'superadmin' | 'moderator';
  type: 'admin_access';
}

export function signUserAccessToken(ctx: AuthenticatedUserContext): string {
  const payload: AccessTokenPayload = {
    sub: ctx.userId,
    nexoId: ctx.nexoId,
    deviceId: ctx.deviceId,
    sid: ctx.sessionId,
    type: 'user_access',
  };
  return jwt.sign(payload, env.jwtAccessSecret, {
    expiresIn: env.jwtAccessExpiresIn as jwt.SignOptions['expiresIn'],
  });
}

export function signAdminAccessToken(ctx: AuthenticatedAdminContext): string {
  const payload: AdminTokenPayload = {
    sub: ctx.adminId,
    username: ctx.username,
    role: ctx.role,
    type: 'admin_access',
  };
  return jwt.sign(payload, env.adminJwtSecret, { expiresIn: '8h' });
}

export async function requireAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      res.status(401).json({ error: 'UNAUTHORIZED', message: 'Autenticação obrigatória.' });
      return;
    }

    const token = header.slice(7).trim();
    const decoded = jwt.verify(token, env.jwtAccessSecret, {
      ignoreExpiration: true,
    }) as AccessTokenPayload;
    if (decoded.type !== 'user_access') {
      res.status(401).json({ error: 'INVALID_TOKEN_TYPE', message: 'Token inválido.' });
      return;
    }

    const [session, device, user] = await Promise.all([
      SessionModel.findOne({
        _id: decoded.sid,
        userId: decoded.sub,
      }).lean(),
      DeviceModel.findOne({
        userId: decoded.sub,
        deviceId: decoded.deviceId,
      }).lean(),
      UserModel.findOne({
        _id: decoded.sub,
      }).lean(),
    ]);

    // Only reject if the user explicitly logged out (session state === 'revoked') or device was explicitly revoked
    if (
      (session && session.state === 'revoked') ||
      (device && device.state === 'revoked') ||
      (user && user.accountStatus === 'suspended')
    ) {
      res.status(401).json({
        error: 'SESSION_OR_DEVICE_REVOKED',
        message: 'Sessão encerrada pelo usuário.',
      });
      return;
    }

    req.auth = {
      userId: user ? String(user._id) : String(decoded.sub),
      nexoId: user ? user.nexoId : decoded.nexoId,
      deviceId: decoded.deviceId,
      sessionId: session ? String(session._id) : String(decoded.sid),
    };

    next();
  } catch {
    res.status(401).json({ error: 'UNAUTHORIZED', message: 'Token expirado ou inválido.' });
  }
}

export async function requireAdminAuth(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      res.status(401).json({ error: 'ADMIN_UNAUTHORIZED', message: 'Acesso administrativo negado.' });
      return;
    }

    const token = header.slice(7).trim();
    const decoded = jwt.verify(token, env.adminJwtSecret) as AdminTokenPayload;
    if (decoded.type !== 'admin_access') {
      res.status(401).json({ error: 'INVALID_ADMIN_TOKEN', message: 'Token administrativo inválido.' });
      return;
    }

    const admin = await AdminModel.findOne({ _id: decoded.sub, active: true }).lean();
    if (!admin) {
      res.status(401).json({ error: 'ADMIN_REVOKED', message: 'Conta administrativa inativa.' });
      return;
    }

    req.adminAuth = {
      adminId: String(admin._id),
      username: admin.username,
      role: admin.role,
    };
    next();
  } catch {
    res.status(401).json({ error: 'ADMIN_UNAUTHORIZED', message: 'Sessão administrativa inválida.' });
  }
}
