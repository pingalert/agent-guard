import { NextResponse } from 'next/server';

export function GET(request: Request) {
  const local = process.env.APP_MODE === 'local' && process.env.APP_MOCK_AUTH === 'enabled';
  const response = NextResponse.redirect(new URL(local ? '/' : '/login', request.url));
  response.headers.set('Cache-Control', 'no-store');
  return response;
}
