package org.sentinelhitl;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/** Resolves project-managed files independently of the process working directory. */
public final class ProjectPaths {
    public static final Path CICIDS2017_ARCHIVE = Path.of("dataset", "CICIDS2017", "MachineLearningCSV.zip");
    private static final int MAX_ANCESTOR_DEPTH = 12;

    private ProjectPaths() { }

    /**
     * Finds the project root using either the process working directory or the code location.
     * Use the Maven project marker; runtime does not depend on a dataset.
     */
    public static Path findProjectRoot(Path workingDirectory, Path codeLocation) {
        List<Path> starts = new ArrayList<>();
        addAncestors(starts, normalizeDirectory(workingDirectory));
        addAncestors(starts, normalizeDirectory(codeLocation));

        for (Path candidate : starts) {
            if (Files.isRegularFile(candidate.resolve("pom.xml"))) return candidate;
        }
        return normalizeDirectory(workingDirectory);
    }

    public static Path datasetArchive(Path projectRoot) {
        return projectRoot.resolve(CICIDS2017_ARCHIVE).normalize();
    }

    /** Training is opt-in; locate a supported local archive or extracted CSV directory. */
    public static Optional<Path> findTrainingSource(Path projectRoot) throws IOException {
        Path dataset = projectRoot.toAbsolutePath().normalize().resolve("dataset");
        Path nested = dataset.resolve("CICIDS2017");
        // Prefer one complete archive over loose CSVs so data are never counted twice.
        for (Path candidate : List.of(nested.resolve("CICIDS2017.zip"),
                nested.resolve("MachineLearningCSV.zip"), dataset.resolve("CICIDS2017.zip"),
                dataset.resolve("MachineLearningCSV.zip"))) {
            if (Files.isRegularFile(candidate)) return Optional.of(candidate);
        }
        for (Path candidate : List.of(nested, dataset)) {
            if (!Files.isDirectory(candidate)) continue;
            try (var paths = Files.walk(candidate)) {
                if (paths.anyMatch(p -> Files.isRegularFile(p) &&
                        p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".csv"))) {
                    return Optional.of(candidate);
                }
            }
        }
        return Optional.empty();
    }

    /** Relative paths refer to the project directory, even when launched from an IDE. */
    public static Path resolveTrainingSource(Path projectRoot, String entered) throws IOException {
        if (entered.isBlank()) return findTrainingSource(projectRoot).orElseThrow(() ->
                new IOException("No local training dataset found. Place CICIDS2017.zip in dataset/CICIDS2017/, or enter an explicit path."));
        Path path = Path.of(entered);
        return (path.isAbsolute() ? path : projectRoot.resolve(path)).toAbsolutePath().normalize();
    }

    private static Path normalizeDirectory(Path path) {
        if (path == null) return Path.of(".").toAbsolutePath().normalize();
        Path normalized = path.toAbsolutePath().normalize();
        if (Files.isRegularFile(normalized)) return normalized.getParent();
        return normalized;
    }

    private static void addAncestors(List<Path> paths, Path start) {
        for (Path current = start; current != null && paths.size() < MAX_ANCESTOR_DEPTH * 2;
             current = current.getParent()) {
            if (!paths.contains(current)) paths.add(current);
        }
    }
}
