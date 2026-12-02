// Files embedded into the binary by Bun (import ... with { type: "file" | "text" }).
declare module "*.ico" {
  const path: string;
  export default path;
}
declare module "*.png" {
  const path: string;
  export default path;
}
declare module "*.ps1" {
  const text: string;
  export default text;
}
