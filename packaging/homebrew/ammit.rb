class Ammit < Formula
  desc "Inspect and judge Docker container security"
  homepage "https://github.com/SNellerz/Ammit"
  version "__VERSION__"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/SNellerz/Ammit/releases/download/v#{version}/ammit_v#{version}_darwin_arm64"
      sha256 "__DARWIN_ARM64_SHA256__"
    else
      url "https://github.com/SNellerz/Ammit/releases/download/v#{version}/ammit_v#{version}_darwin_amd64"
      sha256 "__DARWIN_AMD64_SHA256__"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/SNellerz/Ammit/releases/download/v#{version}/ammit_v#{version}_linux_arm64"
      sha256 "__LINUX_ARM64_SHA256__"
    else
      url "https://github.com/SNellerz/Ammit/releases/download/v#{version}/ammit_v#{version}_linux_amd64"
      sha256 "__LINUX_AMD64_SHA256__"
    end
  end

  def install
    platform = OS.mac? ? "darwin" : "linux"
    bin.install "ammit_v#{version}_#{platform}_#{Hardware::CPU.arm? ? "arm64" : "amd64"}" => "ammit"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ammit --version")
  end
end
