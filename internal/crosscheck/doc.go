// Package crosscheck holds tests that run the three server plugins (nvidia_gpu_snp, nvidia_gpu_tdx, nvidia_gpu)
// against each other: the gpu:* selectors they give for the same GPU evidence, and what each server says to another
// attestor's agent. It also checks that the example configurations in README.md and docs/DESIGN.md parse with each
// server's own Config. It has no code of its own.
package crosscheck
