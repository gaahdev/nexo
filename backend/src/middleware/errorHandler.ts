import { NextFunction, Request, Response } from 'express';
import { ZodError } from 'zod';
import { logger } from '../utils/logger';

export function globalErrorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction
): void {
  if (err instanceof ZodError) {
    res.status(400).json({
      error: 'VALIDATION_ERROR',
      message: 'Payload inválido.',
      details: err.issues.map((i) => ({ path: i.path.join('.'), code: i.code })),
    });
    return;
  }

  logger.error('UNHANDLED_API_ERROR', {
    errorName: err instanceof Error ? err.name : 'UnknownError',
  });

  res.status(500).json({
    error: 'INTERNAL_SERVER_ERROR',
    message: 'Erro interno ao processar a solicitação com segurança.',
  });
}
