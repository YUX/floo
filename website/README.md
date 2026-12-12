# Floo website

Run the following in `website/` inside a checkout with Node.js 22.12 or later and npm.

```sh
npm ci
npm run dev
```

Open [the local preview](http://localhost:5173/floo/). Use `npm run build` to generate `dist/` and `npm run preview` to serve the compiled files.

The Vite configuration reads the package and Zig versions from [build.zig.zon](../build.zig.zon), download names from [targets.json](../packaging/targets.json) and a subset of the [archived measurements](../bench/baseline.json). Restart Vite after changing these files. The chart omits means for incomplete trials. GitHub metadata is optional and loaded by the browser.

[Website CI](../.github/workflows/deploy-website.yml) builds pull requests affecting these files or the website. It deploys from `main` to GitHub Pages under `/floo/`. Adapt `base` in `vite.config.js` for other paths.
