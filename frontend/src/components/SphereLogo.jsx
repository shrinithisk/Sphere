import React from 'react';

export default function SphereLogo({ sizeClass = 'w-9 h-9', iconClass = 'w-5 h-5', bgClass = 'bg-[#27466d] border border-[#527DA5]/35 text-white' }) {
  return (
    <div className={`${sizeClass} ${bgClass} rounded-xl flex items-center justify-center shrink-0 shadow-sm`}>
      <svg
        viewBox="0 0 24 24"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={iconClass}
        aria-hidden="true"
      >
        {/* Center sphere core dot */}
        <circle cx="12" cy="12" r="2.2" fill="currentColor" />
        {/* Orbital nodes at top-left and bottom-right */}
        <circle cx="7.05" cy="7.05" r="1.45" fill="currentColor" />
        <circle cx="16.95" cy="16.95" r="1.45" fill="currentColor" />
        {/* Broken circular orbital rings */}
        <path
          d="M10.2 5.24A7 7 0 0 1 18.76 13.81"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinecap="round"
        />
        <path
          d="M13.81 18.76A7 7 0 0 1 5.24 10.2"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinecap="round"
        />
      </svg>
    </div>
  );
}
