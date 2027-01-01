# The dashboard

The page that `thrianta dashboard` shows. The Go side is `internal/cli/dashboard*.go`: `dashboardserver.go` serves the page and its data, `dashboard.go` and `dashboardhelp.go` make the data.

After a change here, build it and commit the result in `internal/cli/dashboard` too:

```sh
npm ci --ignore-scripts
npm run build
```

- `src/Disturbance.tsx`: the landing picture
- `src/control.tsx`: the pages “Tools” and “Memory”
- `src/pages.tsx`, `src/charts.tsx`, `src/ui.tsx`: the pages and what they are made of
- `src/data.ts`: gets the data every 3 seconds, and keeps what is shown in the address
- `src/index.css`: the colours, dark and light

Show data as text only, never as HTML: names and commands come from others.
