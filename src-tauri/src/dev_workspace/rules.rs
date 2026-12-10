pub(super) struct ArtifactRule {
    pub(super) name: &'static str,
    pub(super) needs: &'static [&'static str],
}

const JS_NEEDS: &[&str] = &["package.json"];
const BUILD_NEEDS: &[&str] = &[
    "package.json",
    "cargo.toml",
    "pyproject.toml",
    "build.gradle",
    "build.gradle.kts",
    "pubspec.yaml",
];
const PY_NEEDS: &[&str] = &["pyproject.toml", "requirements.txt", "pipfile"];
const GRADLE_NEEDS: &[&str] = &["build.gradle", "build.gradle.kts"];
const DOTNET_NEEDS: &[&str] = &["*.csproj", "*.sln"];

pub(super) const ARTIFACT_RULES: &[ArtifactRule] = &[
    ArtifactRule {
        name: "node_modules",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: ".next",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: ".nuxt",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: ".svelte-kit",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: ".astro",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: ".turbo",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: ".parcel-cache",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: ".vite",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: ".angular",
        needs: JS_NEEDS,
    },
    ArtifactRule {
        name: "target",
        needs: &["cargo.toml", "pom.xml"],
    },
    ArtifactRule {
        name: "dist",
        needs: BUILD_NEEDS,
    },
    ArtifactRule {
        name: "build",
        needs: BUILD_NEEDS,
    },
    ArtifactRule {
        name: "out",
        needs: BUILD_NEEDS,
    },
    ArtifactRule {
        name: ".cache",
        needs: BUILD_NEEDS,
    },
    ArtifactRule {
        name: ".venv",
        needs: PY_NEEDS,
    },
    ArtifactRule {
        name: "venv",
        needs: PY_NEEDS,
    },
    ArtifactRule {
        name: "__pycache__",
        needs: PY_NEEDS,
    },
    ArtifactRule {
        name: ".pytest_cache",
        needs: PY_NEEDS,
    },
    ArtifactRule {
        name: ".mypy_cache",
        needs: PY_NEEDS,
    },
    ArtifactRule {
        name: ".ruff_cache",
        needs: PY_NEEDS,
    },
    ArtifactRule {
        name: ".gradle",
        needs: GRADLE_NEEDS,
    },
    ArtifactRule {
        name: ".dart_tool",
        needs: &["pubspec.yaml"],
    },
    ArtifactRule {
        name: "bin",
        needs: DOTNET_NEEDS,
    },
    ArtifactRule {
        name: "obj",
        needs: DOTNET_NEEDS,
    },
];

pub(super) const PROJECT_MANIFESTS: &[&str] = &[
    "package.json",
    "cargo.toml",
    "pyproject.toml",
    "requirements.txt",
    "pipfile",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "pubspec.yaml",
];

pub(super) const STACK_PRIORITY: &[(&str, &str)] = &[
    ("package.json", "Node / JS"),
    ("cargo.toml", "Rust"),
    ("pyproject.toml", "Python"),
    ("requirements.txt", "Python"),
    ("pipfile", "Python"),
    ("go.mod", "Go"),
    ("pom.xml", "Java / Gradle"),
    ("build.gradle", "Java / Gradle"),
    ("build.gradle.kts", "Java / Gradle"),
    ("*.csproj", ".NET"),
    ("*.sln", ".NET"),
    ("pubspec.yaml", "Flutter / Dart"),
];

pub(super) const ROOT_DEV_DIRS: &[&str] = &[
    "Projects",
    "Projeler",
    "Dev",
    "Code",
    "Repos",
    "Work",
    "Workspace",
    "src",
    "git",
    "github",
    "apps",
    "sites",
];

pub(super) const USER_DEV_DIRS: &[&str] = &[
    "source\\repos",
    "Projects",
    "projects",
    "Projeler",
    "Dev",
    "dev",
    "Code",
    "code",
    "Workspace",
    "workspace",
    "work",
    "repos",
    "src",
    "git",
    "github",
    "Documents",
    "Desktop",
];

pub(super) const MONOREPO_DIRS: &[&str] = &["packages", "apps", "crates", "services", "libs"];

pub(super) const SKIP_USER_PROFILES: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "defaultuser0",
    "wdagutilityaccount",
];

pub(super) struct CacheRule {
    pub(super) rel: &'static [&'static str],
    pub(super) kind: &'static str,
    pub(super) name: &'static str,
    pub(super) name_en: &'static str,
    pub(super) can_clean: bool,
    pub(super) note_tr: &'static str,
    pub(super) note_en: &'static str,
}

pub(super) const CACHE_RULES: &[CacheRule] = &[
    CacheRule {
        rel: &[".ollama", "models"],
        kind: "ai_model",
        name: "Ollama yerel LLM modelleri",
        name_en: "Ollama local LLM models",
        can_clean: false,
        note_tr: "Büyük model dosyaları; NTFS Junction ile ikinci diske taşınırsa Ollama yolu değişmeden çalışır.",
        note_en: "Large model weights; an NTFS Junction keeps the Ollama path working after moving them.",
    },
    CacheRule {
        rel: &[".cache", "huggingface"],
        kind: "ai_model",
        name: "Hugging Face model önbelleği",
        name_en: "Hugging Face model cache",
        can_clean: false,
        note_tr: "İndirilen transformer / diffusion modelleri.",
        note_en: "Downloaded transformer / diffusion models.",
    },
    CacheRule {
        rel: &[".lmstudio", "models"],
        kind: "ai_model",
        name: "LM Studio modelleri",
        name_en: "LM Studio models",
        can_clean: false,
        note_tr: "LM Studio yerel GGUF modelleri.",
        note_en: "LM Studio local GGUF models.",
    },
    CacheRule {
        rel: &[".cache", "lm-studio"],
        kind: "ai_model",
        name: "LM Studio önbelleği (eski konum)",
        name_en: "LM Studio cache (legacy path)",
        can_clean: false,
        note_tr: "Eski LM Studio model konumu.",
        note_en: "Legacy LM Studio model location.",
    },
    CacheRule {
        rel: &[".rustup", "toolchains"],
        kind: "toolchain",
        name: "Rust araç zincirleri (rustup)",
        name_en: "Rust toolchains (rustup)",
        can_clean: false,
        note_tr: "Her sürüm 1-2 GB; yalnız taşınabilir, silinmez.",
        note_en: "1-2 GB per toolchain; can be moved but is never deleted.",
    },
    CacheRule {
        rel: &[".cache", "ms-playwright"],
        kind: "toolchain",
        name: "Playwright tarayıcıları",
        name_en: "Playwright browsers",
        can_clean: false,
        note_tr: "İndirilmiş Chromium / Firefox / WebKit paketleri.",
        note_en: "Downloaded Chromium / Firefox / WebKit bundles.",
    },
    CacheRule {
        rel: &[".cargo", "registry", "cache"],
        kind: "pkg_cache",
        name: "Cargo crate önbelleği",
        name_en: "Cargo crate cache",
        can_clean: true,
        note_tr: "Gerektiğinde yeniden indirilir.",
        note_en: "Re-downloaded on demand.",
    },
    CacheRule {
        rel: &[".cargo", "git"],
        kind: "pkg_cache",
        name: "Cargo git bağımlılıkları",
        name_en: "Cargo git dependencies",
        can_clean: true,
        note_tr: "Git tabanlı crate checkout'ları; yeniden çekilir.",
        note_en: "Git-based crate checkouts; re-fetched on demand.",
    },
    CacheRule {
        rel: &[".npm"],
        kind: "pkg_cache",
        name: "npm önbelleği",
        name_en: "npm cache",
        can_clean: true,
        note_tr: "npm install sırasında yeniden oluşur.",
        note_en: "Rebuilt automatically by npm install.",
    },
    CacheRule {
        rel: &[".pnpm-store"],
        kind: "pkg_cache",
        name: "pnpm içerik deposu",
        name_en: "pnpm content store",
        can_clean: true,
        note_tr: "pnpm install sırasında yeniden oluşur.",
        note_en: "Rebuilt automatically by pnpm install.",
    },
    CacheRule {
        rel: &[".bun", "install", "cache"],
        kind: "pkg_cache",
        name: "Bun paket önbelleği",
        name_en: "Bun package cache",
        can_clean: true,
        note_tr: "bun install sırasında yeniden oluşur.",
        note_en: "Rebuilt automatically by bun install.",
    },
    CacheRule {
        rel: &[".nuget", "packages"],
        kind: "pkg_cache",
        name: "NuGet paket önbelleği",
        name_en: "NuGet package cache",
        can_clean: true,
        note_tr: "dotnet restore ile yeniden oluşur.",
        note_en: "Rebuilt by dotnet restore.",
    },
    CacheRule {
        rel: &[".gradle", "caches"],
        kind: "pkg_cache",
        name: "Gradle önbelleği",
        name_en: "Gradle caches",
        can_clean: true,
        note_tr: "Sonraki derlemede yeniden indirilir.",
        note_en: "Re-downloaded on the next build.",
    },
    CacheRule {
        rel: &[".m2", "repository"],
        kind: "pkg_cache",
        name: "Maven yerel deposu",
        name_en: "Maven local repository",
        can_clean: true,
        note_tr: "Bağımlılıklar yeniden indirilir.",
        note_en: "Dependencies are re-downloaded.",
    },
    CacheRule {
        rel: &[".cache", "uv"],
        kind: "pkg_cache",
        name: "uv Python önbelleği",
        name_en: "uv Python cache",
        can_clean: true,
        note_tr: "uv sync sırasında yeniden oluşur.",
        note_en: "Rebuilt by uv sync.",
    },
    CacheRule {
        rel: &[".cache", "pip"],
        kind: "pkg_cache",
        name: "pip önbelleği",
        name_en: "pip cache",
        can_clean: true,
        note_tr: "pip install sırasında yeniden oluşur.",
        note_en: "Rebuilt by pip install.",
    },
    CacheRule {
        rel: &[".cache", "yarn"],
        kind: "pkg_cache",
        name: "Yarn önbelleği",
        name_en: "Yarn cache",
        can_clean: true,
        note_tr: "yarn install sırasında yeniden oluşur.",
        note_en: "Rebuilt by yarn install.",
    },
    CacheRule {
        rel: &[".local", "share", "pnpm", "store"],
        kind: "pkg_cache",
        name: "pnpm XDG içerik deposu",
        name_en: "pnpm XDG content store",
        can_clean: true,
        note_tr: "pnpm install sırasında yeniden oluşur.",
        note_en: "Rebuilt by pnpm install.",
    },
    CacheRule {
        rel: &["go", "pkg", "mod", "cache"],
        kind: "pkg_cache",
        name: "Go modül önbelleği",
        name_en: "Go module cache",
        can_clean: true,
        note_tr: "go build/mod download ile yeniden indirilir.",
        note_en: "Re-downloaded by go build.",
    },
    CacheRule {
        rel: &[".cache", "go-build"],
        kind: "pkg_cache",
        name: "Go derleme önbelleği",
        name_en: "Go build cache",
        can_clean: true,
        note_tr: "Sonraki go build sırasında yeniden oluşur.",
        note_en: "Rebuilt on next go build.",
    },
    CacheRule {
        rel: &[".cache", "yay"],
        kind: "pkg_cache",
        name: "yay AUR derleme önbelleği",
        name_en: "yay AUR build cache",
        can_clean: true,
        note_tr: "Eski AUR kaynak ve paket artıkları.",
        note_en: "Stale AUR build artifacts and packages.",
    },
    CacheRule {
        rel: &[".cache", "paru"],
        kind: "pkg_cache",
        name: "paru AUR derleme önbelleği",
        name_en: "paru AUR build cache",
        can_clean: true,
        note_tr: "Eski AUR kaynak ve paket artıkları.",
        note_en: "Stale AUR build artifacts and packages.",
    },
    CacheRule {
        rel: &[".local", "share", "koboldcpp"],
        kind: "ai_model",
        name: "KoboldCpp modelleri",
        name_en: "KoboldCpp models",
        can_clean: false,
        note_tr: "Yerel yapay zeka modelleri; silinmez, yalnızca taşınabilir.",
        note_en: "Local AI models; never deleted, offloadable only.",
    },
];
