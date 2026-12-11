using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;

var baseUrl = args.ElementAtOrDefault(0) ?? "http://localhost:8080";
var slot = args.ElementAtOrDefault(1) ?? "ETC_SIGNING_TOKEN";
var ckaLabel = args.ElementAtOrDefault(2) ?? throw new InvalidOperationException("Pass the CKA_LABEL returned by POST /api/v1/keys.");
var inputMode = Environment.GetEnvironmentVariable("INPUT_MODE") ?? "DATA";
var token = Environment.GetEnvironmentVariable("ACCESS_TOKEN");
var targetRps = int.TryParse(Environment.GetEnvironmentVariable("TARGET_RPS"), out var rps) && rps > 0 ? rps : 300;
var durationSeconds = int.TryParse(Environment.GetEnvironmentVariable("DURATION_SECONDS"), out var duration) && duration > 0 ? duration : 60;
var maxInFlight = int.TryParse(Environment.GetEnvironmentVariable("MAX_IN_FLIGHT"), out var inflight) && inflight > 0 ? inflight : Math.Max(64, targetRps * 2);

using var handler = new SocketsHttpHandler
{
    PooledConnectionLifetime = TimeSpan.FromMinutes(2),
    MaxConnectionsPerServer = maxInFlight
};
using var client = new HttpClient(handler) { BaseAddress = new Uri(baseUrl), Timeout = TimeSpan.FromSeconds(15) };
if (!string.IsNullOrWhiteSpace(token))
    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

var payloadJson = System.Text.Json.JsonSerializer.Serialize(new
{
    slot,
    CKA_LABEL = ckaLabel,
    algorithm = "RSA_SHA256_PKCS1",
    inputMode,
    data = "Hello Signing Service",
    digestAlgorithm = string.Equals(inputMode, "DIGEST", StringComparison.OrdinalIgnoreCase) ? "SHA256" : null
});
var payloadBytes = Encoding.UTF8.GetBytes(payloadJson);

var latencies = new ConcurrentBag<double>();
var statusCounts = new ConcurrentDictionary<int, int>();
using var inFlightSemaphore = new SemaphoreSlim(maxInFlight, maxInFlight);
var tasks = new List<Task>();
var failures = 0;

var started = Stopwatch.StartNew();
var endAt = DateTimeOffset.UtcNow.AddSeconds(durationSeconds);
var intervalTicks = TimeSpan.TicksPerSecond / targetRps;
var nextTicks = DateTimeOffset.UtcNow.UtcTicks;

while (DateTimeOffset.UtcNow < endAt)
{
    var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
    if (nowTicks < nextTicks)
    {
        await Task.Delay(TimeSpan.FromTicks(Math.Min(nextTicks - nowTicks, TimeSpan.TicksPerMillisecond * 2)));
        continue;
    }

    nextTicks += intervalTicks;
    await inFlightSemaphore.WaitAsync();
    tasks.Add(SendAsync());

    if (tasks.Count >= 2048)
        tasks.RemoveAll(static t => t.IsCompleted);
}

await Task.WhenAll(tasks);
started.Stop();

var sorted = latencies.ToArray();
Array.Sort(sorted);
Console.WriteLine($"Elapsed: {started.Elapsed}; Requests: {sorted.Length + failures}; Success: {sorted.Length}; Failures: {failures}; Actual RPS: {(sorted.Length + failures) / started.Elapsed.TotalSeconds:F2}");
if (sorted.Length > 0)
    Console.WriteLine($"p50={Percentile(sorted, .50):F1}ms p95={Percentile(sorted, .95):F1}ms p99={Percentile(sorted, .99):F1}ms max={sorted[^1]:F1}ms");
if (!statusCounts.IsEmpty)
    Console.WriteLine("Status codes: " + string.Join(", ", statusCounts.OrderBy(kv => kv.Key).Select(kv => $"{kv.Key}={kv.Value}")));

async Task SendAsync()
{
    var startTs = Stopwatch.GetTimestamp();
    try
    {
        using var content = new ByteArrayContent(payloadBytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await client.PostAsync("/api/v1/sign", content);
        statusCounts.AddOrUpdate((int)response.StatusCode, 1, static (_, c) => c + 1);
        if (!response.IsSuccessStatusCode)
            Interlocked.Increment(ref failures);
        else
            latencies.Add(Stopwatch.GetElapsedTime(startTs).TotalMilliseconds);
    }
    catch
    {
        Interlocked.Increment(ref failures);
    }
    finally
    {
        inFlightSemaphore.Release();
    }
}

static double Percentile(double[] values, double percentile) =>
    values[Math.Clamp((int)Math.Ceiling(percentile * values.Length) - 1, 0, values.Length - 1)];
