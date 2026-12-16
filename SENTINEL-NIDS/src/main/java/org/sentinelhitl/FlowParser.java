package org.sentinelhitl;

import java.io.IOException;
import java.nio.file.Path;

/** Adapter contract; a training record has a Boolean label, runtime records never do. */
public interface FlowParser {
    record Row(NetworkFlow flow, Boolean attack, long row, String source) { }
    record Counts(long valid, long invalid, int files) { }
    @FunctionalInterface interface Visitor { void accept(Row row) throws IOException; }
    Counts read(Path path, Visitor visitor) throws IOException;
}
