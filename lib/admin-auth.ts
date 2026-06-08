import bcrypt from 'bcryptjs'
import { cookies } from 'next/headers'
import { SignJWT, jwtVerify } from 'jose'

// Lazy load to avoid build-time errors
const getAdminEmail = () => process.env.ADMIN_EMAIL || ''
const getAdminPasswordHash = () => {
  const hash = process.env.ADMIN_PASSWORD_HASH || ''
  if (!hash) return ''
  return Buffer.from(hash, 'base64').toString('utf-8')
}
const getJwtSecret = () => new TextEncoder().encode(process.env.NEXTAUTH_SECRET || 'default-secret')
export interface AdminSession {
  email: string
  isAdmin: boolean
}

export async function verifyCredentials(email: string, password: string): Promise<boolean> {
  if (email !== getAdminEmail()) return false
  return bcrypt.compare(password, getAdminPasswordHash())
}

export async function createSession(email: string): Promise<string> {
  const token = await new SignJWT({ email, isAdmin: true })
    .setProtectedHeader({ alg: 'HS256' })
    .setExpirationTime('24h')
    .sign(getJwtSecret())

  return token
}

export async function getSession(): Promise<AdminSession | null> {
  const cookieStore = await cookies()
  const token = cookieStore.get('admin-session')?.value

  if (!token) return null

  try {
    const verified = await jwtVerify(token, getJwtSecret())
    const payload = verified.payload as unknown as AdminSession
    return payload
  } catch {
    return null
  }
}

export async function destroySession() {
  const cookieStore = await cookies()
  cookieStore.delete('admin-session')
}