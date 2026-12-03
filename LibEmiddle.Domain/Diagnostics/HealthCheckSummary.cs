namespace LibEmiddle.Domain.Diagnostics
{
    /// <summary>
    /// The outcome of one health check, as recorded in a <see cref="DiagnosticReport"/>.
    /// </summary>
    public class HealthCheckSummary
    {
        /// <summary>
        /// The name of the health check.
        /// </summary>
        public string Name { get; set; } = string.Empty;

        /// <summary>
        /// What the check found. A check that threw is recorded as <see cref="HealthStatus.Critical"/>:
        /// a check that could not run has not shown the component to be healthy.
        /// </summary>
        public HealthStatus Status { get; set; } = HealthStatus.Unknown;

        /// <summary>
        /// The check's own description of what it found.
        /// </summary>
        public string Description { get; set; } = string.Empty;

        /// <summary>
        /// The message of the exception the check reported or threw, if any.
        /// </summary>
        public string? Error { get; set; }

        /// <summary>
        /// Measurements the check attached to its result.
        /// </summary>
        public Dictionary<string, object> Data { get; set; } = new();

        /// <summary>
        /// How long the check took.
        /// </summary>
        public TimeSpan Duration { get; set; }
    }
}
