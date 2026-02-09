export default function ScanLine({ theme }) {
  return (
    <div style={{
      position: "absolute", top: 0, left: 0, right: 0, height: "1px",
      background: `linear-gradient(90deg, transparent, ${theme.scanline}, transparent)`,
      animation: "scanDown 5s ease-in-out infinite", zIndex: 5, pointerEvents: "none",
    }} />
  );
}
