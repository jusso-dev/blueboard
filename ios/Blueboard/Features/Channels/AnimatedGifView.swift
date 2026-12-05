import ImageIO
import SwiftUI
import UIKit

/// Decoded animated GIF (or static image) ready for accurate per-frame playback.
final class AnimatedGifData: @unchecked Sendable {
    struct Frame: Sendable {
        let image: UIImage
        let duration: TimeInterval
    }

    let frames: [Frame]
    let pixelSize: CGSize
    let byteCost: Int

    init(frames: [Frame], pixelSize: CGSize, byteCost: Int) {
        self.frames = frames
        self.pixelSize = pixelSize
        self.byteCost = byteCost
    }

    var aspectRatio: CGFloat? {
        guard pixelSize.width > 0, pixelSize.height > 0 else { return nil }
        return pixelSize.width / pixelSize.height
    }

    /// Decodes GIF/WebP/static image bytes off the main actor, preserving per-frame delays and bounding memory.
    static func decode(from data: Data, maxPixelSize: Int) -> AnimatedGifData? {
        let sourceOptions: [CFString: Any] = [kCGImageSourceShouldCache: false]
        guard let source = CGImageSourceCreateWithData(data as CFData, sourceOptions as CFDictionary) else {
            return nil
        }
        let totalCount = CGImageSourceGetCount(source)
        guard totalCount > 0 else { return nil }

        // Bound the decoded bytes before decoding anything: each frame is at most maxPixelSize on its long side, 4 bytes
        // per pixel. Keep as many frames as fit the budget (and never more than maxFrames), striding through the rest
        // so playback keeps its duration.
        let first = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
        let frameBytes = Self.decodedFrameBytes(
            width: (first?[kCGImagePropertyPixelWidth] as? NSNumber)?.intValue ?? maxPixelSize,
            height: (first?[kCGImagePropertyPixelHeight] as? NSNumber)?.intValue ?? maxPixelSize,
            maxPixelSize: maxPixelSize)
        let maxFrames = Self.frameLimit(frameBytes: frameBytes)
        let strideStep = max(1, (totalCount + maxFrames - 1) / maxFrames)

        var frames: [Frame] = []
        frames.reserveCapacity(min(totalCount, maxFrames))
        var firstSize: CGSize = .zero
        var totalCost = 0

        // Every frame goes through the thumbnail API, which caps the long side at maxPixelSize whatever the frame's
        // header says (or doesn't): there is no full-size decode path, even when a frame has no dimensions.
        let thumbOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
        ]

        var i = 0
        while i < totalCount {
            // A frame that can't be decoded this way is skipped.
            let cgImage = CGImageSourceCreateThumbnailAtIndex(source, i, thumbOptions as CFDictionary)

            if let cgImage {
                let cost = cgImage.bytesPerRow * cgImage.height
                // Frames can be larger than the first one said; never hold more than the budget, the first frame
                // included.
                if !Self.fitsBudget(spent: totalCost, next: cost) { break }
                if firstSize == .zero {
                    firstSize = CGSize(width: cgImage.width, height: cgImage.height)
                }
                // Accumulate delays across skipped frames when striding.
                var delay: TimeInterval = 0
                for j in i..<min(i + strideStep, totalCount) {
                    delay += frameDelay(source: source, index: j)
                }
                frames.append(Frame(image: UIImage(cgImage: cgImage), duration: delay))
                totalCost += cost
            }
            i += strideStep
        }

        guard !frames.isEmpty else { return nil }
        return AnimatedGifData(frames: frames, pixelSize: firstSize, byteCost: max(totalCost, 1))
    }

    /// Most decoded bytes one animation may hold (all frames together).
    static let decodedByteBudget = 48 * 1024 * 1024
    static let maxFrames = 240

    /// Decoded bytes for one frame once scaled so its long side is at most maxPixelSize (RGBA, 4 bytes per pixel).
    static func decodedFrameBytes(width: Int, height: Int, maxPixelSize: Int) -> Int {
        let w = max(1, width), h = max(1, height)
        let scale = min(1.0, Double(maxPixelSize) / Double(max(w, h)))
        return max(1, Int((Double(w) * scale).rounded(.up))) * max(1, Int((Double(h) * scale).rounded(.up))) * 4
    }

    /// Whether one more decoded frame of `next` bytes still fits the budget.
    static func fitsBudget(spent: Int, next: Int) -> Bool { spent + next <= decodedByteBudget }

    /// How many frames fit the budget at this frame size (at least one, at most maxFrames).
    static func frameLimit(frameBytes: Int) -> Int {
        min(maxFrames, max(1, decodedByteBudget / max(1, frameBytes)))
    }

    private static func frameDelay(source: CGImageSource, index: Int) -> TimeInterval {
        guard let props = CGImageSourceCopyPropertiesAtIndex(source, index, nil) as? [CFString: Any] else {
            return 0.1
        }
        var raw: Double?
        if let gif = props[kCGImagePropertyGIFDictionary] as? [CFString: Any] {
            raw = (gif[kCGImagePropertyGIFUnclampedDelayTime] as? Double)
                ?? (gif[kCGImagePropertyGIFDelayTime] as? Double)
        } else if let webp = props[kCGImagePropertyWebPDictionary] as? [CFString: Any] {
            raw = (webp[kCGImagePropertyWebPUnclampedDelayTime] as? Double)
                ?? (webp[kCGImagePropertyWebPDelayTime] as? Double)
        }
        // Standard browser/WebKit clamping: delays <= 11ms default to 100ms.
        guard let d = raw, d > 0.011 else { return 0.1 }
        return min(d, 10.0)
    }
}

/// Blocks redirects to any host outside `Gifs.allowedHosts`, matching the web/API security model.
private final class AllowlistedRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? {
        guard Gifs.isAllowedUrl(request.url?.absoluteString) else { return nil }
        return request
    }
}

/// Privacy-preserving, allowlist-enforced GIF downloader and decoded-frame cache.
/// Never sends board credentials, cookies, or Referer headers to third-party GIF CDNs.
actor GifMediaCache {
    static let shared = GifMediaCache()

    static let maxDownloadBytes = 15 * 1024 * 1024

    private let decodedCache: NSCache<NSString, AnimatedGifData> = {
        let c = NSCache<NSString, AnimatedGifData>()
        c.countLimit = 48
        c.totalCostLimit = 36 * 1024 * 1024
        return c
    }()

    private let session: URLSession = {
        let cfg = URLSessionConfiguration.default
        cfg.urlCache = URLCache(memoryCapacity: 16 * 1024 * 1024, diskCapacity: 64 * 1024 * 1024)
        cfg.requestCachePolicy = .returnCacheDataElseLoad
        cfg.httpShouldSetCookies = false
        cfg.httpCookieAcceptPolicy = .never
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 30
        return URLSession(configuration: cfg, delegate: AllowlistedRedirectDelegate(), delegateQueue: nil)
    }()

    private var inFlight: [String: Task<AnimatedGifData, Error>] = [:]

    enum GifLoadError: Error {
        case disallowedURL
        case badStatus(Int)
        case tooLarge
        case decodeFailed
    }

    /// Reads a byte stream, refusing it the moment it passes `limit`: never holds more than `limit` bytes. Appends in
    /// 64 KB chunks, but counts every byte as it arrives.
    nonisolated static func readCapped<S: AsyncSequence>(_ bytes: S, limit: Int) async throws -> Data where S.Element == UInt8 {
        var data = Data()
        var chunk = [UInt8]()
        chunk.reserveCapacity(64 * 1024)
        for try await byte in bytes {
            // This byte would be number (count + 1): refuse it if that passes the limit.
            if data.count + chunk.count + 1 > limit { throw GifLoadError.tooLarge }
            chunk.append(byte)
            if chunk.count == 64 * 1024 {
                data.append(contentsOf: chunk)
                chunk.removeAll(keepingCapacity: true)
            }
        }
        data.append(contentsOf: chunk)
        return data
    }

    /// A declared length over the limit is refused before any of the body is read. -1 means unknown: read and count.
    nonisolated static func declaredTooLarge(_ expected: Int64) -> Bool {
        expected > Int64(maxDownloadBytes)
    }

    func load(url urlString: String, maxPixelSize: Int) async throws -> AnimatedGifData {
        guard Gifs.isAllowedUrl(urlString), let url = URL(string: urlString) else {
            throw GifLoadError.disallowedURL
        }
        let cacheKey = "\(maxPixelSize):\(urlString)"
        if let hit = decodedCache.object(forKey: cacheKey as NSString) {
            return hit
        }
        if let existing = inFlight[cacheKey] {
            return try await existing.value
        }

        let session = self.session
        let task = Task<AnimatedGifData, Error> {
            var req = URLRequest(url: url)
            req.cachePolicy = .returnCacheDataElseLoad
            req.setValue("image/gif,image/webp,image/*;q=0.8", forHTTPHeaderField: "Accept")

            // Streamed, so the size limit applies while the bytes arrive, not after the whole body is in memory.
            let (bytes, response) = try await session.bytes(for: req)
            if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                throw GifLoadError.badStatus(http.statusCode)
            }
            if let finalURL = response.url?.absoluteString, !Gifs.isAllowedUrl(finalURL) {
                throw GifLoadError.disallowedURL
            }
            guard !Self.declaredTooLarge(response.expectedContentLength) else { throw GifLoadError.tooLarge }
            let data = try await Self.readCapped(bytes, limit: Self.maxDownloadBytes)
            let decoded = try await Task.detached(priority: .userInitiated) {
                guard let gif = AnimatedGifData.decode(from: data, maxPixelSize: maxPixelSize) else {
                    throw GifLoadError.decodeFailed
                }
                return gif
            }.value
            return decoded
        }

        inFlight[cacheKey] = task
        do {
            let result = try await task.value
            decodedCache.setObject(result, forKey: cacheKey as NSString, cost: result.byteCost)
            inFlight[cacheKey] = nil
            return result
        } catch {
            inFlight[cacheKey] = nil
            throw error
        }
    }
}

/// Weak trampoline so CADisplayLink never retains GifPlayerUIView.
@MainActor
private final class DisplayLinkProxy: NSObject {
    weak var target: GifPlayerUIView?

    init(target: GifPlayerUIView) {
        self.target = target
    }

    @objc func tick(_ link: CADisplayLink) {
        guard let target else {
            link.invalidate()
            return
        }
        target.step(link)
    }
}

/// UIKit image view driven by CADisplayLink for exact per-frame GIF timing and automatic offscreen pause.
final class GifPlayerUIView: UIImageView {
    private var gif: AnimatedGifData?
    private var frameIndex = 0
    private var elapsed: TimeInterval = 0
    private var displayLink: CADisplayLink?
    private var lastTimestamp: CFTimeInterval = 0
    private var paused = false

    override init(frame: CGRect) {
        super.init(frame: frame)
        clipsToBounds = true
        setContentHuggingPriority(.defaultLow, for: .horizontal)
        setContentHuggingPriority(.defaultLow, for: .vertical)
        setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        setContentCompressionResistancePriority(.defaultLow, for: .vertical)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func configure(gif: AnimatedGifData?, contentMode: UIView.ContentMode, paused: Bool) {
        if self.contentMode != contentMode {
            self.contentMode = contentMode
        }
        let changedGif = self.gif !== gif
        self.paused = paused
        if changedGif {
            self.gif = gif
            frameIndex = 0
            elapsed = 0
            lastTimestamp = 0
            image = gif?.frames.first?.image
        } else if paused, let first = gif?.frames.first?.image, image == nil {
            image = first
        }
        updatePlayback()
    }

    func stop() {
        displayLink?.invalidate()
        displayLink = nil
        lastTimestamp = 0
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        updatePlayback()
    }

    private func updatePlayback() {
        let shouldPlay = window != nil && !paused && (gif?.frames.count ?? 0) > 1
        if shouldPlay {
            if displayLink == nil {
                lastTimestamp = 0
                let proxy = DisplayLinkProxy(target: self)
                let link = CADisplayLink(target: proxy, selector: #selector(DisplayLinkProxy.tick(_:)))
                link.add(to: .main, forMode: .common)
                displayLink = link
            }
        } else {
            stop()
        }
    }

    fileprivate func step(_ link: CADisplayLink) {
        guard let frames = gif?.frames, frames.count > 1 else {
            updatePlayback()
            return
        }
        if lastTimestamp == 0 {
            lastTimestamp = link.timestamp
            return
        }
        let dt = min(max(link.timestamp - lastTimestamp, 0), 0.1)
        lastTimestamp = link.timestamp
        elapsed += dt

        let currentDuration = frames[frameIndex].duration
        if elapsed >= currentDuration {
            elapsed -= currentDuration
            // Guard against accumulator drift after stalls.
            if elapsed >= currentDuration { elapsed = 0 }
            frameIndex = (frameIndex + 1) % frames.count
            image = frames[frameIndex].image
        }
    }
}

private struct AnimatedGifRepresentable: UIViewRepresentable {
    let gif: AnimatedGifData
    let contentMode: UIView.ContentMode
    let paused: Bool

    func makeUIView(context: Context) -> GifPlayerUIView {
        let view = GifPlayerUIView(frame: .zero)
        view.configure(gif: gif, contentMode: contentMode, paused: paused)
        return view
    }

    func updateUIView(_ uiView: GifPlayerUIView, context: Context) {
        uiView.configure(gif: gif, contentMode: contentMode, paused: paused)
    }

    static func dismantleUIView(_ uiView: GifPlayerUIView, coordinator: ()) {
        uiView.stop()
    }
}

/// Loads and plays an allowlisted animated GIF from GIPHY or Tenor.
/// Respects Reduce Motion by pausing on frame 0 unless explicitly played.
struct RemoteAnimatedGifView: View {
    let url: String
    var contentMode: ContentMode = .fit
    var maxPixelSize: Int = 640
    var paused: Bool = false
    var onLoadedSize: ((CGSize) -> Void)?

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @State private var loaded: AnimatedGifData?
    @State private var failed = false
    @State private var retryToken = 0
    @State private var userPlayingUnderReduceMotion = false

    private var effectivelyPaused: Bool {
        if scenePhase != .active || paused { return true }
        if reduceMotion && !userPlayingUnderReduceMotion { return true }
        return false
    }

    var body: some View {
        Group {
            if let loaded {
                ZStack(alignment: .bottomTrailing) {
                    AnimatedGifRepresentable(
                        gif: loaded,
                        contentMode: contentMode == .fill ? .scaleAspectFill : .scaleAspectFit,
                        paused: effectivelyPaused
                    )
                    if reduceMotion && loaded.frames.count > 1 && !paused {
                        Button {
                            userPlayingUnderReduceMotion.toggle()
                        } label: {
                            Label(userPlayingUnderReduceMotion ? "Pause" : "GIF", systemImage: userPlayingUnderReduceMotion ? "pause.fill" : "play.fill")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 4)
                                .background(.ultraThinMaterial, in: .capsule)
                                .foregroundStyle(.primary)
                        }
                        .buttonStyle(.plain)
                        .padding(6)
                        .accessibilityLabel(userPlayingUnderReduceMotion ? "Pause GIF animation" : "Play GIF animation")
                    }
                }
            } else if failed {
                VStack(spacing: 6) {
                    Image(systemName: "photo.badge.exclamationmark")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                    Button("Retry") {
                        failed = false
                        retryToken += 1
                    }
                    .font(.caption.weight(.semibold))
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(.fill.quaternary)
            } else {
                ZStack {
                    Rectangle().fill(.fill.quaternary)
                    ProgressView().controlSize(.small)
                }
            }
        }
        .task(id: "\(url)#\(maxPixelSize)#\(retryToken)") {
            loaded = nil
            failed = false
            do {
                let gif = try await GifMediaCache.shared.load(url: url, maxPixelSize: maxPixelSize)
                loaded = gif
                if gif.pixelSize != .zero {
                    onLoadedSize?(gif.pixelSize)
                }
            } catch is CancellationError {
            } catch {
                failed = true
            }
        }
    }
}
