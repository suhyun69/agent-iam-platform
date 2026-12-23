package io.agentiam.test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** 여러 요청을 같은 순간에 보낸다. */
public final class Race {

    /** @param error 실패했을 때만 있다 */
    public record Outcome<T>(T value, Throwable error) {

        public boolean succeeded() {
            return error == null;
        }
    }

    private Race() {
    }

    /** 같은 일을 {@code count}번 동시에 시작한다. */
    public static <T> List<Outcome<T>> run(int count, Callable<T> task) {
        return run(Collections.nCopies(count, task));
    }

    /** 모두 준비된 뒤 한꺼번에 시작하고, 결과를 넣은 순서대로 준다. */
    public static <T> List<Outcome<T>> run(List<? extends Callable<T>> tasks) {
        var ready = new CountDownLatch(tasks.size());
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var futures = new ArrayList<Future<T>>();
            for (var task : tasks) {
                futures.add(executor.submit(() -> {
                    ready.countDown();
                    ready.await();
                    return task.call();
                }));
            }
            var outcomes = new ArrayList<Outcome<T>>();
            for (var future : futures) {
                try {
                    outcomes.add(new Outcome<>(future.get(), null));
                } catch (ExecutionException e) {
                    outcomes.add(new Outcome<>(null, e.getCause()));
                }
            }
            return outcomes;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
