import React, { useState, useEffect, useRef } from 'react';
import axios from 'axios';
import {
  Shield,
  User,
  ArrowRight,
  GitBranch,
  CheckCircle2,
  Lock,
  Sparkles,
  FileText,
  ScanSearch,
  Sun,
  Moon
} from 'lucide-react';
import { API_BASE_URL } from '../config';
import SphereLogo from './SphereLogo';

function ParticleSphereCanvas({ isLight }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    let animId;

    const width = 560;
    const height = 560;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.scale(dpr, dpr);

    // Generate Fibonacci sphere lattice points
    const numPoints = 120;
    const points = [];
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < numPoints; i++) {
      const y = 1 - (i / (numPoints - 1)) * 2;
      const radiusAtY = Math.sqrt(1 - y * y);
      const theta = goldenAngle * i;
      points.push({
        x: Math.cos(theta) * radiusAtY,
        y,
        z: Math.sin(theta) * radiusAtY
      });
    }

    let angleY = 0;
    const angleX = 0.28;

    const render = () => {
      ctx.clearRect(0, 0, width, height);
      angleY += 0.0028;

      const cosY = Math.cos(angleY);
      const sinY = Math.sin(angleY);
      const cosX = Math.cos(angleX);
      const sinX = Math.sin(angleX);
      const radius = 205;
      const cx = width / 2;
      const cy = height / 2;

      // Subtle atmospheric radial glow behind sphere
      const glow = ctx.createRadialGradient(cx, cy, 20, cx, cy, radius * 1.25);
      glow.addColorStop(0, isLight ? 'rgba(59, 130, 246, 0.14)' : 'rgba(56, 189, 248, 0.22)');
      glow.addColorStop(0.55, isLight ? 'rgba(37, 99, 235, 0.05)' : 'rgba(37, 99, 235, 0.10)');
      glow.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.25, 0, Math.PI * 2);
      ctx.fill();

      const projected = points.map((p) => {
        const x1 = p.x * cosY - p.z * sinY;
        const z1 = p.z * cosY + p.x * sinY;
        const y2 = p.y * cosX - z1 * sinX;
        const z2 = z1 * cosX + p.y * sinX;
        const scale = 3.2 / (3.2 - z2);
        return {
          sx: cx + x1 * radius * scale,
          sy: cy + y2 * radius * scale,
          z: z2,
          scale
        };
      });

      // Draw wireframe connections between nearby points
      for (let i = 0; i < projected.length; i++) {
        for (let j = i + 1; j < projected.length; j++) {
          const dx = projected[i].sx - projected[j].sx;
          const dy = projected[i].sy - projected[j].sy;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 68) {
            const depthAlpha = Math.max(0.06, ((projected[i].z + projected[j].z + 2) / 4) * 0.48);
            const lineAlpha = depthAlpha * (1 - dist / 68);
            ctx.strokeStyle = isLight
              ? `rgba(59, 130, 246, ${lineAlpha.toFixed(3)})`
              : `rgba(96, 165, 250, ${lineAlpha.toFixed(3)})`;
            ctx.lineWidth = 0.9;
            ctx.beginPath();
            ctx.moveTo(projected[i].sx, projected[i].sy);
            ctx.lineTo(projected[j].sx, projected[j].sy);
            ctx.stroke();
          }
        }
      }

      // Draw glowing nodes
      projected
        .slice()
        .sort((a, b) => a.z - b.z)
        .forEach((pt) => {
          const alpha = Math.max(0.20, ((pt.z + 1) / 2) * 0.95);
          const nodeRadius = pt.z > 0.35 ? 2.4 : 1.5;
          ctx.fillStyle = isLight
            ? `rgba(37, 99, 235, ${alpha.toFixed(3)})`
            : `rgba(147, 197, 253, ${alpha.toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(pt.sx, pt.sy, nodeRadius, 0, Math.PI * 2);
          ctx.fill();
        });

      animId = requestAnimationFrame(render);
    };

    render();
    return () => cancelAnimationFrame(animId);
  }, [isLight]);

  return (
    <canvas
      ref={canvasRef}
      style={{ width: '560px', height: '560px' }}
      className="pointer-events-none select-none opacity-90"
    />
  );
}

export default function Login({ onLoginSuccess, theme, setTheme }) {
  const [isRegister, setIsRegister] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(false);
  const [loading, setLoading] = useState(false);

  const authSectionRef = useRef(null);
  const capabilitiesRef = useRef(null);
  const usernameInputRef = useRef(null);

  const isLight = theme === 'light';

  const scrollToAuth = (registerMode = null) => {
    if (registerMode !== null) {
      setIsRegister(registerMode);
      setError('');
      setSuccess(false);
    }
    authSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setTimeout(() => {
      usernameInputRef.current?.focus({ preventScroll: true });
    }, 500);
  };

  const scrollToCapabilities = () => {
    capabilitiesRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess(false);
    setLoading(true);

    const endpoint = isRegister ? '/api/auth/register' : '/api/auth/login';

    try {
      const response = await axios.post(`${API_BASE_URL}${endpoint}`, {
        username,
        password,
      });

      if (isRegister) {
        setSuccess(true);
        setUsername('');
        setPassword('');
        setTimeout(() => {
          setIsRegister(false);
          setSuccess(false);
        }, 1500);
      } else {
        const { access_token, username: loggedUsername } = response.data;
        localStorage.setItem('token', access_token);
        localStorage.setItem('username', loggedUsername);
        onLoginSuccess(access_token, loggedUsername);
      }
    } catch (err) {
      setError(err.response?.data?.detail || `${isRegister ? 'Registration' : 'Authentication'} failed. Please try again.`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className={`min-h-screen relative overflow-x-hidden flex flex-col ${
        isLight
          ? 'bg-slate-50 text-slate-900'
          : 'bg-[#020510] text-slate-100'
      }`}
    >
      {/* Cosmic Blue Atmosphere Glow */}
      {!isLight && (
        <>
          <div className="absolute -top-40 left-1/4 w-[620px] h-[620px] rounded-full bg-blue-600/10 blur-[150px] pointer-events-none" />
          <div className="absolute top-32 right-0 w-[680px] h-[680px] rounded-full bg-indigo-600/15 blur-[160px] pointer-events-none" />
        </>
      )}

      {/* Clean Sticky Top Navigation */}
      <header
        className={`sticky top-0 z-30 backdrop-blur-md border-b ${
          isLight ? 'bg-white/90 border-slate-200' : 'bg-[#020510]/85 border-slate-800/70'
        }`}
      >
        <div className="max-w-7xl mx-auto w-full px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <SphereLogo
              sizeClass="w-9 h-9"
              iconClass="w-5 h-5"
              bgClass={
                isLight
                  ? 'bg-blue-600 text-white shadow-md shadow-blue-600/20'
                  : 'bg-[#1a3154] border border-blue-400/30 text-white shadow-lg shadow-blue-600/20'
              }
            />
            <div>
              <span className={`text-lg font-bold tracking-tight block leading-none ${isLight ? 'text-slate-900' : 'text-white'}`}>
                Sphere AI
              </span>
              <span className={`text-[9px] font-semibold uppercase tracking-widest block mt-0.5 ${isLight ? 'text-slate-500' : 'text-blue-300/70'}`}>
                Security Intelligence
              </span>
            </div>
          </div>

          <div className="hidden md:flex items-center gap-7 text-xs font-medium">
            <button
              type="button"
              onClick={scrollToCapabilities}
              className={`cursor-pointer transition-colors ${isLight ? 'text-slate-600 hover:text-slate-900' : 'text-slate-300 hover:text-white'}`}
            >
              Capabilities
            </button>
            <button
              type="button"
              onClick={scrollToCapabilities}
              className={`cursor-pointer transition-colors ${isLight ? 'text-slate-600 hover:text-slate-900' : 'text-slate-300 hover:text-white'}`}
            >
              Build-Safe Fixes
            </button>
            <a
              href={`${API_BASE_URL}/docs`}
              target="_blank"
              rel="noopener noreferrer"
              className={`hover:underline ${isLight ? 'text-blue-600 hover:text-blue-700' : 'text-blue-400 hover:text-blue-300'}`}
            >
              API Docs
            </a>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => scrollToAuth(false)}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-lg shadow-blue-600/25 transition-all cursor-pointer focus:outline-none"
            >
              Login
            </button>
            <button
              type="button"
              onClick={() => setTheme(isLight ? 'dark' : 'light')}
              className={`p-2 rounded-lg border transition-all cursor-pointer focus:outline-none ${
                isLight
                  ? 'bg-white border-slate-200 text-slate-700 hover:bg-slate-100'
                  : 'bg-[#0a1226] border-slate-800 text-slate-300 hover:text-white hover:border-slate-700'
              }`}
              title="Toggle appearance"
            >
              {isLight ? <Moon className="w-4 h-4" /> : <Sun className="w-4 h-4" />}
            </button>
          </div>
        </div>
      </header>

      {/* SECTION 1: Hero + Full Unobstructed 3D Wireframe Sphere */}
      <section className="relative z-10 max-w-7xl mx-auto w-full px-6 pt-12 pb-16 lg:pt-16 lg:pb-24">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
          {/* Left Hero Copy */}
          <div className="lg:col-span-6 space-y-7">
            <div
              className={`inline-flex items-center gap-2 px-3 py-1 rounded-full text-[11px] font-medium border ${
                isLight
                  ? 'bg-blue-50 border-blue-200 text-blue-700'
                  : 'bg-[#0a1226]/90 border-blue-500/25 text-blue-300'
              }`}
            >
              <span className="w-1.5 h-1.5 rounded-full bg-blue-400 animate-pulse" />
              <span>Continuous Code &amp; Pipeline Protection</span>
            </div>

            <div className="space-y-4">
              <h1
                className={`text-4xl sm:text-5xl lg:text-[54px] font-bold tracking-tight leading-[1.1] uppercase ${
                  isLight ? 'text-slate-900' : 'text-white'
                }`}
              >
                Code Protected.
                <br />
                Fixes Verified.
                <br />
                <span className="bg-gradient-to-r from-blue-400 via-sky-400 to-indigo-400 bg-clip-text text-transparent">
                  Zero Broken Builds.
                </span>
              </h1>

              <p
                className={`text-sm sm:text-base max-w-lg leading-relaxed ${
                  isLight ? 'text-slate-600' : 'text-slate-400'
                }`}
              >
                Paste a GitHub repository link or upload a ZIP folder. Sphere catches hidden security flaws, verifies patches before they touch your main branch, and opens ready-to-merge Pull Requests.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={() => scrollToAuth(false)}
                className="px-6 py-3 rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white text-xs sm:text-sm font-bold shadow-lg shadow-blue-600/30 flex items-center gap-2 transition-all transform hover:-translate-y-0.5 cursor-pointer"
              >
                <span>Sign In to Workspace</span>
                <ArrowRight className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => scrollToAuth(true)}
                className={`px-5 py-3 rounded-xl text-xs sm:text-sm font-semibold border transition-all cursor-pointer ${
                  isLight
                    ? 'bg-white border-slate-200 text-slate-800 hover:bg-slate-100'
                    : 'bg-[#0a1226]/80 border-slate-800 text-slate-200 hover:border-blue-500/40'
                }`}
              >
                Create Free Account
              </button>
            </div>
          </div>

          {/* Right Column: Clean, Completely Visible 3D Wireframe Sphere */}
          <div className="lg:col-span-6 flex items-center justify-center">
            <div className="relative flex items-center justify-center max-w-full overflow-hidden">
              <ParticleSphereCanvas isLight={isLight} />
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 2: User-Focused Capabilities Strip */}
      <section
        ref={capabilitiesRef}
        className={`relative z-10 border-t ${
          isLight ? 'border-slate-200 bg-white' : 'border-slate-800/70 bg-[#040917]'
        }`}
      >
        <div className="max-w-7xl mx-auto w-full px-6 py-16">
          <div className="text-center max-w-2xl mx-auto mb-10">
            <span className={`text-[11px] font-bold uppercase tracking-widest ${isLight ? 'text-blue-600' : 'text-blue-400'}`}>
              What Sphere Does For You
            </span>
            <h2 className={`text-2xl sm:text-3xl font-bold mt-2 ${isLight ? 'text-slate-900' : 'text-white'}`}>
              From Scan to Green Pull Request in Minutes
            </h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            <div
              className={`flex flex-col gap-3.5 p-5 rounded-xl border transition-colors ${
                isLight
                  ? 'bg-slate-50 border-slate-200 hover:border-blue-400'
                  : 'bg-[#0a1226]/80 border-slate-800/80 hover:border-blue-500/40'
              }`}
            >
              <div className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${isLight ? 'bg-blue-50 text-blue-600' : 'bg-blue-500/10 text-blue-400'}`}>
                <ScanSearch className="w-5 h-5" />
              </div>
              <div>
                <h3 className={`text-sm font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Find Every Hidden Risk
                </h3>
                <p className={`text-xs mt-1.5 leading-relaxed ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Spot leaked secrets, vulnerable packages, unsafe containers, and risky code in one fast scan.
                </p>
              </div>
            </div>

            <div
              className={`flex flex-col gap-3.5 p-5 rounded-xl border transition-colors ${
                isLight
                  ? 'bg-slate-50 border-slate-200 hover:border-emerald-400'
                  : 'bg-[#0a1226]/80 border-slate-800/80 hover:border-emerald-500/40'
              }`}
            >
              <div className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${isLight ? 'bg-emerald-50 text-emerald-600' : 'bg-emerald-500/10 text-emerald-400'}`}>
                <CheckCircle2 className="w-5 h-5" />
              </div>
              <div>
                <h3 className={`text-sm font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Build-Safe Verification
                </h3>
                <p className={`text-xs mt-1.5 leading-relaxed ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Predicts if an update could break your tests and validates patches cleanly before merging.
                </p>
              </div>
            </div>

            <div
              className={`flex flex-col gap-3.5 p-5 rounded-xl border transition-colors ${
                isLight
                  ? 'bg-slate-50 border-slate-200 hover:border-indigo-400'
                  : 'bg-[#0a1226]/80 border-slate-800/80 hover:border-indigo-500/40'
              }`}
            >
              <div className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${isLight ? 'bg-indigo-50 text-indigo-600' : 'bg-indigo-500/10 text-indigo-400'}`}>
                <GitBranch className="w-5 h-5" />
              </div>
              <div>
                <h3 className={`text-sm font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  One-Click GitHub PRs
                </h3>
                <p className={`text-xs mt-1.5 leading-relaxed ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Review exact before-and-after diffs and create automated Pull Requests with live CI tracking.
                </p>
              </div>
            </div>

            <div
              className={`flex flex-col gap-3.5 p-5 rounded-xl border transition-colors ${
                isLight
                  ? 'bg-slate-50 border-slate-200 hover:border-sky-400'
                  : 'bg-[#0a1226]/80 border-slate-800/80 hover:border-sky-500/40'
              }`}
            >
              <div className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${isLight ? 'bg-sky-50 text-sky-600' : 'bg-sky-500/10 text-sky-400'}`}>
                <FileText className="w-5 h-5" />
              </div>
              <div>
                <h3 className={`text-sm font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                  Clear AI Guidance &amp; PDFs
                </h3>
                <p className={`text-xs mt-1.5 leading-relaxed ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Understand real attack scenarios in plain English, chat with an AI guide, and export PDF reports.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 3: Dedicated Sign In / Create Account Card */}
      <section
        ref={authSectionRef}
        id="login-section"
        className={`relative z-10 border-t py-20 px-6 ${
          isLight ? 'border-slate-200 bg-slate-50' : 'border-slate-800/70 bg-[#020510]'
        }`}
      >
        <div className="max-w-md mx-auto w-full">
          <div
            className={`rounded-2xl p-8 border backdrop-blur-xl shadow-2xl ${
              isLight
                ? 'bg-white border-slate-200 shadow-slate-200/70'
                : 'bg-[#070d1f]/95 border-slate-800/80 shadow-black/60'
            }`}
          >
            <div className="mb-5 text-center">
              <div className={`inline-flex items-center gap-1.5 text-[11px] font-semibold mb-1 ${isLight ? 'text-blue-600' : 'text-blue-300'}`}>
                <Sparkles className="w-3.5 h-3.5 text-blue-400" />
                <span>Workspace Access</span>
              </div>
              <h2 className={`text-xl font-bold ${isLight ? 'text-slate-900' : 'text-white'}`}>
                {isRegister ? 'Create your Sphere account' : 'Sign in to Sphere'}
              </h2>
              <p className={`text-xs mt-1 ${isLight ? 'text-slate-500' : 'text-slate-400'}`}>
                Access your security dashboard, audit history, and automated fixes.
              </p>
            </div>

            {/* Tab Selector */}
            <div
              className={`flex p-1 border rounded-xl mb-6 ${
                isLight ? 'bg-slate-100 border-slate-200' : 'bg-[#040814] border-slate-800/80'
              }`}
            >
              <button
                type="button"
                onClick={() => { setIsRegister(false); setError(''); setSuccess(false); }}
                className={`flex-1 py-2 text-xs font-bold rounded-lg transition-all cursor-pointer focus:outline-none ${
                  !isRegister
                    ? 'bg-blue-600 text-white shadow'
                    : isLight ? 'text-slate-600 hover:text-slate-900' : 'text-slate-400 hover:text-white'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => { setIsRegister(true); setError(''); setSuccess(false); }}
                className={`flex-1 py-2 text-xs font-bold rounded-lg transition-all cursor-pointer focus:outline-none ${
                  isRegister
                    ? 'bg-blue-600 text-white shadow'
                    : isLight ? 'text-slate-600 hover:text-slate-900' : 'text-slate-400 hover:text-white'
                }`}
              >
                Create Account
              </button>
            </div>

            {/* Status Alerts */}
            {error && (
              <div className="bg-red-500/10 border border-red-500/30 text-red-400 text-xs rounded-xl p-3.5 mb-5 leading-relaxed">
                {error}
              </div>
            )}

            {success && (
              <div className="bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs rounded-xl p-3.5 mb-5 leading-relaxed flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                Account created successfully! Redirecting to Sign In...
              </div>
            )}

            {/* Authentication Form */}
            <form onSubmit={handleAuthSubmit} className="space-y-4">
              <div>
                <label className={`block text-[10px] font-bold uppercase tracking-widest mb-1.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Username
                </label>
                <div className="relative">
                  <User className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                  <input
                    ref={usernameInputRef}
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className={`w-full border rounded-xl py-2.5 pl-10 pr-4 text-xs focus:outline-none transition-colors ${
                      isLight
                        ? 'bg-slate-50 border-slate-200 text-slate-900 placeholder-slate-400 focus:border-blue-500'
                        : 'bg-[#050a18] border-slate-800 text-white placeholder-slate-500 focus:border-blue-500'
                    }`}
                    placeholder="developer"
                  />
                </div>
              </div>

              <div>
                <label className={`block text-[10px] font-bold uppercase tracking-widest mb-1.5 ${isLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  Password
                </label>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className={`w-full border rounded-xl py-2.5 pl-10 pr-4 text-xs focus:outline-none transition-colors ${
                      isLight
                        ? 'bg-slate-50 border-slate-200 text-slate-900 placeholder-slate-400 focus:border-blue-500'
                        : 'bg-[#050a18] border-slate-800 text-white placeholder-slate-500 focus:border-blue-500'
                    }`}
                    placeholder="••••••••"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || success}
                className="w-full mt-2 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white font-bold text-xs py-3 rounded-xl shadow-lg shadow-blue-600/25 flex items-center justify-center gap-1.5 transition-all transform hover:-translate-y-0.5 active:translate-y-0 disabled:opacity-50 cursor-pointer focus:outline-none"
              >
                <span>{loading ? 'Processing...' : isRegister ? 'Register Account' : 'Sign In'}</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>
          </div>
        </div>
      </section>
    </div>
  );
}
