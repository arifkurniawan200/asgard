import { Link, NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  AppWindow,
  ArrowLeft,
  FlaskConical,
  Globe,
  KeyRound,
  LogOut,
  Shield,
  ShieldCheck,
  Terminal,
  Users,
  UsersRound,
} from "lucide-react";
import { useAuth } from "../../lib/auth";

const navItems = [
  { to: "/admin/users", label: "Users", icon: Users },
  { to: "/admin/groups", label: "Groups", icon: UsersRound },
  { to: "/admin/apps", label: "Protected Apps", icon: AppWindow },
  { to: "/admin/policies", label: "Policies", icon: Shield },
  { to: "/admin/simulator", label: "Policy Simulator", icon: FlaskConical },
  { to: "/admin/service-tokens", label: "Service Tokens", icon: Terminal },
  { to: "/admin/oidc", label: "OIDC Providers", icon: Globe },
  { to: "/admin/sessions", label: "Active Sessions", icon: KeyRound },
  { to: "/admin/audit-logs", label: "Audit Logs", icon: Activity },
];

export function AdminLayout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  return (
    <div className="min-h-screen bg-canvas flex flex-col lg:flex-row">
      <aside className="lg:w-64 bg-surface border-b lg:border-b-0 lg:border-r border-line flex flex-col justify-between shrink-0">
        <div>
          <div className="h-16 px-5 border-b border-line flex items-center justify-between">
            <Link to="/portal" className="flex items-center gap-2.5 font-semibold text-ink">
              <div className="w-7 h-7 rounded-md bg-fjord text-white flex items-center justify-center">
                <ShieldCheck className="w-4 h-4" />
              </div>
              <span>Asgard Admin</span>
            </Link>
          </div>

          <nav className="p-3 flex lg:flex-col gap-1 overflow-x-auto">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `inline-flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium whitespace-nowrap transition-colors ${
                      isActive
                        ? "bg-fjord text-white"
                        : "text-muted hover:text-ink hover:bg-canvas"
                    }`
                  }
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
          </nav>
        </div>

        <div className="hidden lg:block p-4 border-t border-line space-y-3">
          <div className="text-xs">
            <div className="font-medium text-ink truncate">{user?.display_name}</div>
            <div className="text-muted font-mono truncate">{user?.email}</div>
          </div>
          <div className="flex items-center gap-2">
            <Link
              to="/portal"
              className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg border border-line hover:bg-canvas px-2.5 py-1.5 text-xs font-medium text-ink"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Portal</span>
            </Link>
            <button
              type="button"
              onClick={() => void logout().then(() => navigate("/login"))}
              className="inline-flex items-center justify-center gap-1 rounded-lg border border-line hover:border-deny/50 hover:text-deny px-2.5 py-1.5 text-xs text-muted cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-6 lg:p-8 max-w-6xl">
        <Outlet />
      </main>
    </div>
  );
}
