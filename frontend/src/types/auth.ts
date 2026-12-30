export type UserRole = 'user' | 'admin';

export interface User {
  id: string;
  full_name: string;
  email: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  last_login_at: string | null;
}

export interface RegisterPayload {
  full_name: string;
  email: string;
  password: string;
  confirm_password: string;
}

export interface LoginPayload {
  email: string;
  password: string;
}

export interface RegisterResponse {
  message: string;
  user: User;
}

export interface AuthSessionResponse {
  message: string;
  user: User | null;
  expires_in: number;
  mfa_required?: boolean;
}

export interface MessageResponse {
  message: string;
}

export interface SessionItem {
  id: string;
  created_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface SessionListResponse {
  sessions: SessionItem[];
  total: number;
}

export interface AdminUserListResponse {
  users: User[];
  total: number;
}
