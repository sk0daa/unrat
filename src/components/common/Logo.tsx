/** Same drawing as assets/logo.svg. */
export function Logo({ size = 16 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <rect x="1" y="1" width="62" height="62" rx="13" fill="#131316" stroke="#37373D" strokeWidth="2"/>
      <path d="M14 27 L32 37 V55 L14 45 Z" fill="#8E8E99"/>
      <path d="M50 27 L32 37 V55 L50 45 Z" fill="#D5D5DD"/>
      <path d="M32 9 L50 19 L32 29 L14 19 Z" stroke="#E8E8EC" strokeWidth="3" strokeLinejoin="round"/>
      <path d="M32 16.5 L36.5 19 L32 21.5 L27.5 19 Z" fill="#E05B62"/>
    </svg>
  );
}
