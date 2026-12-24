# Default recipe: list available commands
default:
    @just --list

# Format all code (Rust + Nix + Markdown)
fmt:
    treefmt

# Check formatting (Rust + Nix + Markdown)
fmt-check:
    treefmt --fail-on-change --no-cache

# Run clippy lints
lint:
    cargo clippy --all-targets --all-features -- -D warnings

# Find dead Nix code
lint-nix:
    deadnix --fail nix/ flake.nix

# Run all tests
test:
    cargo test --all-features

# Run tests with verbose output
test-verbose:
    cargo test --all-features -- --nocapture

# Build release
build:
    cargo build --release --all-features

# Generate documentation
doc *args='':
    cargo doc --no-deps --all-features {{args}}

# Clean build artifacts
clean:
    cargo clean

# Run CI checks locally
ci: fmt-check lint lint-nix test build doc
    @echo "All CI checks passed!"

# Review snapshot test changes
snap:
    cargo insta test --review
