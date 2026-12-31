class Localdns < Formula
  desc "Local caching DNS resolver"
  homepage "https://github.com/bithubakkount/dns"
  license :cannot_represent # all rights reserved, see LICENSE
  # Install with --HEAD until there is a tagged release. Then add:
  #   url "https://github.com/bithubakkount/dns/archive/refs/tags/vX.Y.Z.tar.gz"
  #   sha256 "..."
  head "https://github.com/bithubakkount/dns.git", branch: "master"

  depends_on "go" => :build

  def install
    system "go", "build", *std_go_args(ldflags: "-s -w"), "./cmd/localdns"
    (etc/"localdns").install "configs/localdns.yaml" unless (etc/"localdns/localdns.yaml").exist?
  end

  service do
    run [opt_bin/"localdns", "--config", etc/"localdns/localdns.yaml"]
    keep_alive true
    run_at_load true
    require_root true
    process_type :background
    error_log_path var/"log/localdns.log"
    log_path var/"log/localdns.log"
    working_dir HOMEBREW_PREFIX
  end

  test do
    assert_match(/^\d+\.\d+\.\d+$/, shell_output("#{bin}/localdns --version"))
    system bin/"localdns", "--config", etc/"localdns/localdns.yaml", "--check-config"
  end
end
