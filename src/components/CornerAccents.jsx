export default function CornerAccents({ theme }) {
  const corners = [
    { top: -1, left: -1, borderTop: `2px solid ${theme.cornerAccent}`, borderLeft: `2px solid ${theme.cornerAccent}` },
    { top: -1, right: -1, borderTop: `2px solid ${theme.cornerAccent}`, borderRight: `2px solid ${theme.cornerAccent}` },
    { bottom: -1, left: -1, borderBottom: `2px solid ${theme.cornerAccent}`, borderLeft: `2px solid ${theme.cornerAccent}` },
    { bottom: -1, right: -1, borderBottom: `2px solid ${theme.cornerAccent}`, borderRight: `2px solid ${theme.cornerAccent}` },
  ];

  return (
    <>
      {corners.map((s, i) => (
        <div key={i} style={{ position: "absolute", width: 10, height: 10, pointerEvents: "none", opacity: 0.35, ...s }} />
      ))}
    </>
  );
}
