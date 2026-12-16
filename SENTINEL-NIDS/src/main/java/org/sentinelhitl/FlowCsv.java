package org.sentinelhitl;

import java.io.IOException;
import java.util.ArrayList;

/** Strict single-line quoted CSV reader shared by parser adapters. */
final class FlowCsv {
    private FlowCsv() {}
    static String[] split(String line) throws IOException {
        ArrayList<String> result = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false, ended = false;
        for (int i=0;i<line.length();i++) {
            char ch=line.charAt(i);
            if (quoted) {
                if (ch=='"' && i+1<line.length() && line.charAt(i+1)=='"') { field.append('"'); i++; }
                else if (ch=='"') { quoted=false; ended=true; }
                else field.append(ch);
            } else if (ch==',') { result.add(field.toString()); field.setLength(0); ended=false; }
            else if (ch=='"' && field.toString().isBlank() && !ended) { field.setLength(0); quoted=true; }
            else if (ch=='"' || (ended && !Character.isWhitespace(ch)))
                throw new IOException("Unexpected quote or trailing character");
            else if (!ended) field.append(ch);
        }
        if (quoted) throw new IOException("Unclosed quoted field");
        result.add(field.toString());
        return result.toArray(String[]::new);
    }
}
