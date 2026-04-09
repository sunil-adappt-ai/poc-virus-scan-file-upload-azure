// ═══════════════════════════════════════════════════════════════════════════════
//  AzureBlobLargeFileUploader.cs
//  Combines:
//    • Large file upload (4 approaches)
//    • Virus scanning via Microsoft Defender for Storage (blob index tag polling)
//
//  NuGet packages required:
//    dotnet add package Azure.Storage.Blobs
// ═══════════════════════════════════════════════════════════════════════════════

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Azure;
using Azure.Core;
using Azure.Storage;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;
using Azure.Storage.Sas;

namespace AzureBlobStorage
{
    // ───────────────────────────────────────────────────────────────────────────
    // Virus scan result model
    // ───────────────────────────────────────────────────────────────────────────

    public enum VirusScanStatus
    {
        Unknown,
        Pending,            // Defender hasn't written a result tag yet
        NoThreatsFound,
        Malicious,
        ScanFailed
    }

    public class VirusScanResult
    {
        public VirusScanStatus Status { get; init; }
        public string BlobName { get; init; } = string.Empty;
        public string? ThreatName { get; init; }
        public string RawTagValue { get; init; } = string.Empty;

        public bool IsSafe => Status == VirusScanStatus.NoThreatsFound;
        public bool IsMalicious => Status == VirusScanStatus.Malicious;
    }

    // ───────────────────────────────────────────────────────────────────────────
    // AzureBlobVirusScanner
    //
    // How it works:
    //   Microsoft Defender for Storage scans every uploaded blob and writes the
    //   result as blob index tags automatically:
    //     "Malware Scanning Scan Result"  → "No threats found" | "Malicious"
    //     "Malware Scanning Scan Details" → JSON with threat name
    //
    // Prerequisites:
    //   1. Enable Microsoft Defender for Storage on your storage account.
    //   2. Turn on "On-upload malware scanning" in the Defender settings blade.
    // ───────────────────────────────────────────────────────────────────────────

    public class AzureBlobVirusScanner
    {
        private const string TagScanResult = "Malware Scanning Scan Result";
        private const string TagScanDetails = "Malware Scanning Scan Details";
        private const string ResultNoThreats = "No threats found";
        private const string ResultMalicious = "Malicious";

        private readonly BlobContainerClient _containerClient;
        private readonly string _connectionString;

        public AzureBlobVirusScanner(string connectionString, string containerName)
        {
            _connectionString = connectionString;
            _containerClient = new BlobContainerClient(connectionString, containerName);
        }

        // ── 1. Instant check: read tags once, no polling ─────────────────────

        /// <summary>
        /// Reads the Defender for Storage index tags on an already-uploaded blob
        /// and returns the current scan result immediately (no polling).
        /// </summary>
        public async Task<VirusScanResult> GetScanResultAsync(string blobName)
        {
            var blobClient = _containerClient.GetBlobClient(blobName);

            try
            {
                var tagsResponse = await blobClient.GetTagsAsync();
                var tags = tagsResponse.Value.Tags;

                tags.TryGetValue(TagScanResult, out var scanResult);
                tags.TryGetValue(TagScanDetails, out var scanDetails);

                var status = scanResult switch
                {
                    ResultNoThreats => VirusScanStatus.NoThreatsFound,
                    ResultMalicious => VirusScanStatus.Malicious,
                    null => VirusScanStatus.Pending,
                    _ => VirusScanStatus.Unknown
                };

                return new VirusScanResult
                {
                    Status = status,
                    BlobName = blobName,
                    ThreatName = status == VirusScanStatus.Malicious ? scanDetails : null,
                    RawTagValue = scanResult ?? string.Empty
                };
            }
            catch (RequestFailedException ex) when (ex.Status == 404)
            {
                Console.WriteLine($"[VirusScanner] Blob '{blobName}' not found.");
                return new VirusScanResult { Status = VirusScanStatus.ScanFailed, BlobName = blobName };
            }
        }

        // ── 2. Polled check: retry until Defender writes a result ─────────────

        /// <summary>
        /// Polls blob index tags until Defender writes a definitive scan result,
        /// or until the timeout elapses. Typical latency: seconds to ~2 minutes.
        /// </summary>
        public async Task<VirusScanResult> WaitForScanResultAsync(
            string blobName,
            TimeSpan? timeout = null,
            TimeSpan? pollInterval = null,
            CancellationToken cancel = default)
        {
            var effectiveTimeout = timeout ?? TimeSpan.FromMinutes(5);
            var effectiveInterval = pollInterval ?? TimeSpan.FromSeconds(10);

            Console.WriteLine($"\n[VirusScanner] Waiting for scan on '{blobName}' " +
                              $"(timeout {effectiveTimeout.TotalMinutes:F0} min, " +
                              $"poll every {effectiveInterval.TotalSeconds:F0}s)...");

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            cts.CancelAfter(effectiveTimeout);

            while (!cts.Token.IsCancellationRequested)
            {
                var result = await GetScanResultAsync(blobName);

                if (result.Status == VirusScanStatus.Pending ||
                    result.Status == VirusScanStatus.Unknown)
                {
                    Console.WriteLine($"  [{DateTime.UtcNow:HH:mm:ss}] Scan pending — " +
                                      $"retrying in {effectiveInterval.TotalSeconds}s...");
                    try { await Task.Delay(effectiveInterval, cts.Token); }
                    catch (TaskCanceledException) { break; }
                    continue;
                }

                return result;  // Got a definitive answer
            }

            Console.WriteLine($"[VirusScanner] Timeout — scan result unavailable for '{blobName}'.");
            return new VirusScanResult
            {
                Status = VirusScanStatus.ScanFailed,
                BlobName = blobName,
                ThreatName = "Timeout waiting for Defender scan result"
            };
        }

        // ── 3. Delete a confirmed-malicious blob ─────────────────────────────

        /// <summary>
        /// Permanently deletes a blob that Defender flagged as malicious.
        /// Returns false and skips deletion if the blob is not malicious.
        /// </summary>
        public async Task<bool> DeleteMaliciousBlobAsync(VirusScanResult scanResult)
        {
            if (!scanResult.IsMalicious)
            {
                Console.WriteLine($"[VirusScanner] Skipping delete — '{scanResult.BlobName}' is not malicious.");
                return false;
            }

            Console.WriteLine($"[VirusScanner] ⚠ Deleting MALICIOUS blob '{scanResult.BlobName}' " +
                              $"(Threat: {scanResult.ThreatName})...");

            var blobClient = _containerClient.GetBlobClient(scanResult.BlobName);
            await blobClient.DeleteIfExistsAsync(DeleteSnapshotsOption.IncludeSnapshots);

            Console.WriteLine($"[VirusScanner] '{scanResult.BlobName}' deleted.");
            return true;
        }

        // ── 4. Quarantine: copy to a separate container, then delete source ──

        /// <summary>
        /// Moves a malicious blob to a quarantine container rather than deleting it.
        /// Preserves the file for forensics / audit while removing it from production.
        /// </summary>
        public async Task QuarantineMaliciousBlobAsync(
            VirusScanResult scanResult,
            string quarantineContainerName)
        {
            if (!scanResult.IsMalicious)
            {
                Console.WriteLine("[VirusScanner] Skipping quarantine — blob is not malicious.");
                return;
            }

            Console.WriteLine($"[VirusScanner] Moving malicious blob '{scanResult.BlobName}' " +
                              $"→ '{quarantineContainerName}'...");

            var quarantineContainer = new BlobContainerClient(_connectionString, quarantineContainerName);
            await quarantineContainer.CreateIfNotExistsAsync();

            var sourceBlobClient = _containerClient.GetBlobClient(scanResult.BlobName);
            var destBlobClient = quarantineContainer.GetBlobClient(
                $"{DateTime.UtcNow:yyyyMMdd-HHmmss}_{scanResult.BlobName}");

            var copyOp = await destBlobClient.StartCopyFromUriAsync(sourceBlobClient.Uri);
            await copyOp.WaitForCompletionAsync();
            await sourceBlobClient.DeleteIfExistsAsync(DeleteSnapshotsOption.IncludeSnapshots);

            Console.WriteLine($"[VirusScanner] Blob quarantined at: {destBlobClient.Uri}");
        }
    }

    // ───────────────────────────────────────────────────────────────────────────
    // AzureBlobLargeFileUploader  (4 upload approaches)
    // ───────────────────────────────────────────────────────────────────────────

    public class AzureBlobLargeFileUploader
    {
        private readonly string _connectionString;
        private readonly string _containerName;

        public AzureBlobLargeFileUploader(string connectionString, string containerName)
        {
            _connectionString = connectionString;
            _containerName = containerName;
        }

        // ── Approach 1: SDK auto-chunking via StorageTransferOptions ─────────

        /// <summary>
        /// Uploads using the SDK's built-in parallel block upload.
        /// Best for most use cases — simple, fast, reliable.
        /// </summary>
        public async Task<BlobClient> UploadWithTransferOptionsAsync(string blobName, string filePath)
        {
            Console.WriteLine($"\n[Upload-1] '{filePath}' → StorageTransferOptions...");

            var blobClient = GetBlobClient(blobName);

            var uploadOptions = new BlobUploadOptions
            {
                TransferOptions = new StorageTransferOptions
                {
                    MaximumConcurrency = 8,
                    InitialTransferSize = 4 * 1024 * 1024,   // 4 MB first block
                    MaximumTransferSize = 8 * 1024 * 1024    // 8 MB subsequent blocks
                },
                ProgressHandler = new Progress<long>(bytes =>
                    Console.WriteLine($"  Progress: {bytes / (1024 * 1024):F1} MB transferred"))
            };

            await using var fileStream = File.OpenRead(filePath);
            await blobClient.UploadAsync(fileStream, uploadOptions);

            Console.WriteLine($"[Upload-1] Complete → {blobClient.Uri}");
            return blobClient;
        }

        // ── Approach 2: Manual block staging (resumable) ─────────────────────

        /// <summary>
        /// Stages individual 4 MB blocks then commits them.
        /// Best when you need resumable uploads or custom per-block retry logic.
        /// </summary>
        public async Task<BlockBlobClient> UploadInBlocksAsync(
            string blobName,
            string filePath,
            int blockSizeBytes = 4 * 1024 * 1024)
        {
            Console.WriteLine($"\n[Upload-2] '{filePath}' → manual block staging...");

            var containerClient = new BlobContainerClient(_connectionString, _containerName);
            var blockBlobClient = containerClient.GetBlockBlobClient(blobName);
            var blockIds = new List<string>();
            var buffer = new byte[blockSizeBytes];
            int blockNumber = 0;
            long uploaded = 0;

            await using var fileStream = File.OpenRead(filePath);
            long totalSize = fileStream.Length;
            int bytesRead;

            while ((bytesRead = await fileStream.ReadAsync(buffer, 0, blockSizeBytes)) > 0)
            {
                var blockId = Convert.ToBase64String(
                    Encoding.UTF8.GetBytes(blockNumber.ToString("d6")));

                using var blockStream = new MemoryStream(buffer, 0, bytesRead);
                await blockBlobClient.StageBlockAsync(blockId, blockStream);

                blockIds.Add(blockId);
                uploaded += bytesRead;
                blockNumber++;

                Console.WriteLine($"  Block {blockNumber} | " +
                                  $"{uploaded / (1024 * 1024):F1}/{totalSize / (1024 * 1024):F1} MB " +
                                  $"({(double)uploaded / totalSize * 100:F1}%)");
            }

            await blockBlobClient.CommitBlockListAsync(blockIds);
            Console.WriteLine($"[Upload-2] Complete → {blockBlobClient.Uri}");
            return blockBlobClient;
        }

        // ── Approach 3: SAS URI for direct client-side upload ────────────────

        /// <summary>
        /// Returns a short-lived SAS URI clients can use to upload directly to Azure.
        /// Your server never proxies the file bytes — ideal for browsers or mobile apps.
        /// </summary>
        public Uri GenerateSasUploadUri(string blobName, int expiryHours = 2)
        {
            Console.WriteLine($"\n[Upload-3] Generating SAS URI for '{blobName}'...");

            var blobClient = GetBlobClient(blobName);

            var sasBuilder = new BlobSasBuilder
            {
                BlobContainerName = _containerName,
                BlobName = blobName,
                Resource = "b",
                ExpiresOn = DateTimeOffset.UtcNow.AddHours(expiryHours)
            };
            sasBuilder.SetPermissions(BlobSasPermissions.Write | BlobSasPermissions.Create);

            Uri sasUri = blobClient.GenerateSasUri(sasBuilder);
            Console.WriteLine($"[Upload-3] SAS URI (valid {expiryHours}h) → {sasUri}");
            return sasUri;
        }

        // ── Approach 4: Upload with exponential-backoff retry policy ─────────

        /// <summary>
        /// Uploads with an exponential backoff retry policy baked into the client.
        /// Best for production workloads on unstable or high-latency networks.
        /// </summary>
        public async Task<BlobClient> UploadWithRetryPolicyAsync(string blobName, string filePath)
        {
            Console.WriteLine($"\n[Upload-4] '{filePath}' → with retry policy...");

            var clientOptions = new BlobClientOptions
            {
                Retry =
                {
                    MaxRetries = 5,
                    Mode       = RetryMode.Exponential,
                    Delay      = TimeSpan.FromSeconds(2),
                    MaxDelay   = TimeSpan.FromSeconds(60)
                }
            };

            var blobServiceClient = new BlobServiceClient(_connectionString, clientOptions);
            var containerClient = blobServiceClient.GetBlobContainerClient(_containerName);
            var blobClient = containerClient.GetBlobClient(blobName);

            var uploadOptions = new BlobUploadOptions
            {
                TransferOptions = new StorageTransferOptions
                {
                    MaximumConcurrency = 4,
                    MaximumTransferSize = 8 * 1024 * 1024
                },
                ProgressHandler = new Progress<long>(bytes =>
                    Console.WriteLine($"  Progress: {bytes / (1024 * 1024):F1} MB"))
            };

            await using var fileStream = File.OpenRead(filePath);
            await blobClient.UploadAsync(fileStream, uploadOptions);

            Console.WriteLine($"[Upload-4] Complete → {blobClient.Uri}");
            return blobClient;
        }

        // ── Helper ────────────────────────────────────────────────────────────

        private BlobClient GetBlobClient(string blobName)
        {
            var containerClient = new BlobContainerClient(_connectionString, _containerName);
            containerClient.CreateIfNotExists();
            return containerClient.GetBlobClient(blobName);
        }
    }

    // ───────────────────────────────────────────────────────────────────────────
    // SecureUploadOrchestrator  (upload + scan + quarantine in one call)
    // ───────────────────────────────────────────────────────────────────────────

    public class SecureUploadOrchestrator
    {
        private readonly AzureBlobLargeFileUploader _uploader;
        private readonly AzureBlobVirusScanner _scanner;
        private readonly string _quarantineContainer;

        public SecureUploadOrchestrator(
            string connectionString,
            string uploadContainer,
            string quarantineContainer = "quarantine")
        {
            _quarantineContainer = quarantineContainer;
            _uploader = new AzureBlobLargeFileUploader(connectionString, uploadContainer);
            _scanner = new AzureBlobVirusScanner(connectionString, uploadContainer);
        }

        /// <summary>
        /// Full secure pipeline:
        ///   1. Upload file to Azure Blob Storage.
        ///   2. Poll until Microsoft Defender for Storage writes a scan result.
        ///   3a. Clean      → log and return.
        ///   3b. Malicious  → quarantine (or delete) the blob.
        ///   3c. Inconclusive → log for manual review.
        /// </summary>
        public async Task<VirusScanResult> UploadAndScanAsync(
            string filePath,
            string blobName,
            bool quarantineIfMalicious = true,
            CancellationToken cancel = default)
        {
            Console.WriteLine($"\n{'═',60}");
            Console.WriteLine($"  Secure Upload Pipeline → {Path.GetFileName(filePath)}");
            Console.WriteLine($"{'═',60}");

            // Step 1 ── Upload
            await _uploader.UploadWithTransferOptionsAsync(blobName, filePath);

            // Step 2 ── Wait for virus scan result
            var scanResult = await _scanner.WaitForScanResultAsync(
                blobName,
                timeout: TimeSpan.FromMinutes(10),
                pollInterval: TimeSpan.FromSeconds(15),
                cancel: cancel);

            // Step 3 ── Act
            Console.WriteLine($"\n[Pipeline] Scan result: {scanResult.Status}");

            switch (scanResult.Status)
            {
                case VirusScanStatus.NoThreatsFound:
                    Console.WriteLine($"[Pipeline] ✅ '{blobName}' is CLEAN — safe to use.");
                    break;

                case VirusScanStatus.Malicious:
                    Console.WriteLine($"[Pipeline] ⚠ '{blobName}' is MALICIOUS! Threat: {scanResult.ThreatName}");
                    if (quarantineIfMalicious)
                        await _scanner.QuarantineMaliciousBlobAsync(scanResult, _quarantineContainer);
                    else
                        await _scanner.DeleteMaliciousBlobAsync(scanResult);
                    break;

                default:
                    Console.WriteLine($"[Pipeline] ⚠ Scan inconclusive for '{blobName}'. Manual review recommended.");
                    break;
            }

            return scanResult;
        }
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Entry point — demos all four upload approaches + full secure scan pipeline
    // ───────────────────────────────────────────────────────────────────────────

    class Program
    {
        static async Task Main(string[] args)
        {
            // ── Replace with your actual Azure Storage values ─────────────────
            const string connectionString = "DefaultEndpointsProtocol=https;AccountName=<YOUR_ACCOUNT>;AccountKey=<YOUR_KEY>;EndpointSuffix=core.windows.net";
            const string uploadContainer = "large-uploads";
            const string quarantineContainer = "quarantine";
            const string localFilePath = "large_file.xlsx";

            //CreateDummyFile(localFilePath, sizeMb: 50);

            var uploader = new AzureBlobLargeFileUploader(connectionString, uploadContainer);
            var scanner = new AzureBlobVirusScanner(connectionString, uploadContainer);

            try
            {
                // ── Upload demos ─────────────────────────────────────────────────

                // Approach 1: SDK auto-chunking
                await uploader.UploadWithTransferOptionsAsync("large_file.xlsx", localFilePath);

                // Approach 2: Manual block staging
                await uploader.UploadInBlocksAsync("large_file.xlsx", localFilePath);

                //// Approach 3: SAS URI for direct client-side upload
                //Uri sasUri = uploader.GenerateSasUploadUri("blob-sas-upload.bin", expiryHours: 1);
                //Console.WriteLine($"\nShare this SAS URI with your client:\n  {sasUri}");

                // Approach 4: Upload with retry policy
                await uploader.UploadWithRetryPolicyAsync("large_file.xlsx", localFilePath);

                // ── Standalone virus scan demos ───────────────────────────────────

                // Instant check (read tags once, no polling)
                var instantResult = await scanner.GetScanResultAsync("large_file.xlsx");
                Console.WriteLine($"\n[Scanner] Instant check: {instantResult.Status}");

                // Polled check (waits up to 5 minutes for Defender to write the tag)
                var polledResult = await scanner.WaitForScanResultAsync(
                    "blob-manual-blocks.bin",
                    timeout: TimeSpan.FromMinutes(5),
                    pollInterval: TimeSpan.FromSeconds(10));
                Console.WriteLine($"[Scanner] Polled check:  {polledResult.Status}");

                // Delete if malicious (demo — will no-op if clean)
                await scanner.DeleteMaliciousBlobAsync(polledResult);

                // ── Full secure pipeline: upload → scan → quarantine/delete ──────

                var orchestrator = new SecureUploadOrchestrator(
                    connectionString,
                    uploadContainer,
                    quarantineContainer);

                var pipelineResult = await orchestrator.UploadAndScanAsync(
                    filePath: localFilePath,
                    blobName: "large_file.xlsx",
                    quarantineIfMalicious: true);

                Console.WriteLine($"\nPipeline final outcome: {pipelineResult.Status}");
            }
            catch (RequestFailedException ex)
            {
                Console.WriteLine($"\nAzure error [{ex.Status}] {ex.ErrorCode}: {ex.Message}");
            }
            finally
            {
                File.Delete(localFilePath);
                Console.WriteLine("\nAll demos complete.");
            }
        }

        /// <summary>Creates a local binary test file of the given size.</summary>
        //static void CreateDummyFile(string path, int sizeMb)
        //{
        //    Console.WriteLine($"Creating {sizeMb} MB test file at '{path}'...");
        //    var rng = new Random();
        //    using var fs = File.OpenWrite(path);
        //    var chunk = new byte[1024 * 1024];
        //    for (int i = 0; i < sizeMb; i++)
        //    {
        //        rng.NextBytes(chunk);
        //        fs.Write(chunk, 0, chunk.Length);
        //    }
        //}
    }
}
