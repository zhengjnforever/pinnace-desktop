#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavutil/channel_layout.h>
#include <libavutil/error.h>
#include <libavutil/frame.h>
#include <libavutil/hwcontext.h>
#include <libavutil/imgutils.h>
#include <libavutil/mem.h>
#include <libavutil/pixfmt.h>
#include <libswresample/swresample.h>
#include <libswscale/swscale.h>

/* =========================================================================
 * Video Decoder (HEVC -> RGBA8888, with HW accel + automatic SW fallback)
 * ========================================================================= */

typedef struct PinnaceVideoDecoder {
    AVCodecContext *ctx;
    AVBufferRef *hw_device_ctx;
    enum AVPixelFormat hw_pix_fmt;
    int using_hw;

    AVPacket *pkt;
    AVFrame *frame;
    AVFrame *sw_frame;

    struct SwsContext *sws;
    int sws_w;
    int sws_h;
    enum AVPixelFormat sws_fmt;

    uint8_t *rgba_buf;
    size_t rgba_cap;
} PinnaceVideoDecoder;

static enum AVPixelFormat get_hw_format(AVCodecContext *ctx, const enum AVPixelFormat *pix_fmts) {
    PinnaceVideoDecoder *dec = (PinnaceVideoDecoder *)ctx->opaque;
    if (dec && dec->using_hw) {
        for (const enum AVPixelFormat *p = pix_fmts; *p != AV_PIX_FMT_NONE; p++) {
            if (*p == dec->hw_pix_fmt) {
                return *p;
            }
        }
    }
    return pix_fmts[0];
}

static int init_video_codec(PinnaceVideoDecoder *dec, int prefer_hw) {
    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_HEVC);
    if (!codec) {
        return -1;
    }

    dec->ctx = avcodec_alloc_context3(codec);
    if (!dec->ctx) {
        return -2;
    }

    dec->ctx->opaque = dec;
    dec->ctx->flags |= AV_CODEC_FLAG_LOW_DELAY;
    dec->ctx->flags2 |= AV_CODEC_FLAG2_FAST;
    dec->ctx->thread_count = 0;
    dec->ctx->thread_type = FF_THREAD_SLICE;

    dec->using_hw = 0;
    dec->hw_pix_fmt = AV_PIX_FMT_NONE;

    if (prefer_hw) {
        enum AVHWDeviceType hw_type = AV_HWDEVICE_TYPE_NONE;
#if defined(__APPLE__)
        hw_type = AV_HWDEVICE_TYPE_VIDEOTOOLBOX;
#elif defined(_WIN32)
        hw_type = AV_HWDEVICE_TYPE_D3D11VA;
#endif
        if (hw_type != AV_HWDEVICE_TYPE_NONE) {
            for (int i = 0;; i++) {
                const AVCodecHWConfig *cfg = avcodec_get_hw_config(codec, i);
                if (!cfg) break;
                if ((cfg->methods & AV_CODEC_HW_CONFIG_METHOD_HW_DEVICE_CTX) && cfg->device_type == hw_type) {
                    if (av_hwdevice_ctx_create(&dec->hw_device_ctx, hw_type, NULL, NULL, 0) >= 0) {
                        dec->hw_pix_fmt = cfg->pix_fmt;
                        dec->ctx->hw_device_ctx = av_buffer_ref(dec->hw_device_ctx);
                        dec->ctx->get_format = get_hw_format;
                        dec->using_hw = 1;
                    }
                    break;
                }
            }
        }
    }

    if (avcodec_open2(dec->ctx, codec, NULL) < 0) {
        if (dec->using_hw) {
            avcodec_free_context(&dec->ctx);
            av_buffer_unref(&dec->hw_device_ctx);
            dec->using_hw = 0;
            dec->hw_pix_fmt = AV_PIX_FMT_NONE;
            return init_video_codec(dec, 0);
        }
        avcodec_free_context(&dec->ctx);
        return -3;
    }

    return 0;
}

PinnaceVideoDecoder *pinnace_video_decoder_new(int prefer_hw) {
    PinnaceVideoDecoder *dec = (PinnaceVideoDecoder *)calloc(1, sizeof(PinnaceVideoDecoder));
    if (!dec) return NULL;

    dec->pkt = av_packet_alloc();
    dec->frame = av_frame_alloc();
    dec->sw_frame = av_frame_alloc();
    dec->sws_fmt = AV_PIX_FMT_NONE;

    if (!dec->pkt || !dec->frame || !dec->sw_frame) {
        av_packet_free(&dec->pkt);
        av_frame_free(&dec->frame);
        av_frame_free(&dec->sw_frame);
        free(dec);
        return NULL;
    }

    if (init_video_codec(dec, prefer_hw) < 0) {
        av_packet_free(&dec->pkt);
        av_frame_free(&dec->frame);
        av_frame_free(&dec->sw_frame);
        free(dec);
        return NULL;
    }

    return dec;
}

int pinnace_video_decoder_is_hw(const PinnaceVideoDecoder *dec) {
    return dec ? dec->using_hw : 0;
}

int pinnace_video_decoder_decode(
    PinnaceVideoDecoder *dec,
    const uint8_t *annexb_data,
    size_t len,
    const uint8_t **out_rgba,
    int *out_w,
    int *out_h,
    size_t *out_rgba_len
) {
    if (!dec || !annexb_data || len == 0 || !out_rgba || !out_w || !out_h || !out_rgba_len) {
        return -1;
    }

    av_packet_unref(dec->pkt);
    if (av_new_packet(dec->pkt, (int)len) < 0) {
        return -2;
    }
    memcpy(dec->pkt->data, annexb_data, len);

    int ret = avcodec_send_packet(dec->ctx, dec->pkt);
    av_packet_unref(dec->pkt);
    if (ret < 0 && ret != AVERROR(EAGAIN)) {
        /* If HW decode fails on e.g. 4:4:4 profile, transparently fall back to SW */
        if (dec->using_hw) {
            avcodec_free_context(&dec->ctx);
            av_buffer_unref(&dec->hw_device_ctx);
            if (init_video_codec(dec, 0) == 0) {
                if (av_new_packet(dec->pkt, (int)len) < 0) return -2;
                memcpy(dec->pkt->data, annexb_data, len);
                ret = avcodec_send_packet(dec->ctx, dec->pkt);
                av_packet_unref(dec->pkt);
            }
        }
        if (ret < 0 && ret != AVERROR(EAGAIN)) {
            return ret;
        }
    }

    ret = avcodec_receive_frame(dec->ctx, dec->frame);
    if (ret == AVERROR(EAGAIN) || ret == AVERROR_EOF) {
        return 0;
    }
    if (ret < 0) {
        return ret;
    }

    AVFrame *src = dec->frame;
    if (dec->using_hw && dec->frame->format == dec->hw_pix_fmt) {
        av_frame_unref(dec->sw_frame);
        if (av_hwframe_transfer_data(dec->sw_frame, dec->frame, 0) < 0) {
            av_frame_unref(dec->frame);
            return -4;
        }
        src = dec->sw_frame;
    }

    int w = src->width;
    int h = src->height;
    enum AVPixelFormat fmt = (enum AVPixelFormat)src->format;
    if (w <= 0 || h <= 0) {
        av_frame_unref(dec->frame);
        return -5;
    }

    if (!dec->sws || dec->sws_w != w || dec->sws_h != h || dec->sws_fmt != fmt) {
        sws_freeContext(dec->sws);
        dec->sws = sws_getContext(
            w, h, fmt,
            w, h, AV_PIX_FMT_RGBA,
            SWS_FAST_BILINEAR, NULL, NULL, NULL
        );
        if (!dec->sws) {
            av_frame_unref(dec->frame);
            return -6;
        }
        dec->sws_w = w;
        dec->sws_h = h;
        dec->sws_fmt = fmt;
    }

    size_t needed = (size_t)w * (size_t)h * 4;
    if (dec->rgba_cap < needed) {
        uint8_t *new_buf = (uint8_t *)realloc(dec->rgba_buf, needed);
        if (!new_buf) {
            av_frame_unref(dec->frame);
            return -7;
        }
        dec->rgba_buf = new_buf;
        dec->rgba_cap = needed;
    }

    uint8_t *dst_data[4] = { dec->rgba_buf, NULL, NULL, NULL };
    int dst_linesize[4] = { w * 4, 0, 0, 0 };

    sws_scale(dec->sws, (const uint8_t *const *)src->data, src->linesize, 0, h, dst_data, dst_linesize);
    av_frame_unref(dec->frame);

    *out_rgba = dec->rgba_buf;
    *out_w = w;
    *out_h = h;
    *out_rgba_len = needed;
    return 1;
}

void pinnace_video_decoder_free(PinnaceVideoDecoder *dec) {
    if (!dec) return;
    sws_freeContext(dec->sws);
    avcodec_free_context(&dec->ctx);
    av_buffer_unref(&dec->hw_device_ctx);
    av_packet_free(&dec->pkt);
    av_frame_free(&dec->frame);
    av_frame_free(&dec->sw_frame);
    free(dec->rgba_buf);
    free(dec);
}

/* =========================================================================
 * Audio Decoder (AAC-ELD 48kHz stereo 480 samples/frame -> interleaved f32)
 * ========================================================================= */

typedef struct PinnaceAudioDecoder {
    AVCodecContext *ctx;
    AVPacket *pkt;
    AVFrame *frame;
    SwrContext *swr;
    int swr_in_rate;
    int swr_in_channels;
    enum AVSampleFormat swr_in_fmt;

    float *pcm_buf;
    size_t pcm_cap; /* in float samples (interleaved stereo) */
} PinnaceAudioDecoder;

static int open_aac_eld_ctx(PinnaceAudioDecoder *dec) {
    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_AAC);
    if (!codec) return -1;

    dec->ctx = avcodec_alloc_context3(codec);
    if (!dec->ctx) return -2;

    /* ISO/IEC 14496-3 AudioSpecificConfig for ER AAC-ELD (AOT=39), 48000 Hz, stereo, frameLengthFlag=1 (480 samples) */
    static const uint8_t asc[4] = { 0xF8, 0xE6, 0x50, 0x00 };
    dec->ctx->extradata = (uint8_t *)av_mallocz(sizeof(asc) + AV_INPUT_BUFFER_PADDING_SIZE);
    if (!dec->ctx->extradata) {
        avcodec_free_context(&dec->ctx);
        return -3;
    }
    memcpy(dec->ctx->extradata, asc, sizeof(asc));
    dec->ctx->extradata_size = (int)sizeof(asc);
    dec->ctx->sample_rate = 48000;
    av_channel_layout_default(&dec->ctx->ch_layout, 2);

    if (avcodec_open2(dec->ctx, codec, NULL) < 0) {
        avcodec_free_context(&dec->ctx);
        return -4;
    }
    return 0;
}

PinnaceAudioDecoder *pinnace_audio_decoder_new(void) {
    PinnaceAudioDecoder *dec = (PinnaceAudioDecoder *)calloc(1, sizeof(PinnaceAudioDecoder));
    if (!dec) return NULL;

    dec->pkt = av_packet_alloc();
    dec->frame = av_frame_alloc();
    dec->swr_in_fmt = AV_SAMPLE_FMT_NONE;

    if (!dec->pkt || !dec->frame) {
        av_packet_free(&dec->pkt);
        av_frame_free(&dec->frame);
        free(dec);
        return NULL;
    }

    if (open_aac_eld_ctx(dec) < 0) {
        av_packet_free(&dec->pkt);
        av_frame_free(&dec->frame);
        free(dec);
        return NULL;
    }

    return dec;
}

int pinnace_audio_decoder_sample_rate(const PinnaceAudioDecoder *dec) {
    return (dec && dec->ctx) ? dec->ctx->sample_rate : 0;
}

int pinnace_audio_decoder_frame_size(const PinnaceAudioDecoder *dec) {
    return (dec && dec->ctx) ? dec->ctx->frame_size : 0;
}

int pinnace_audio_decoder_channels(const PinnaceAudioDecoder *dec) {
    return (dec && dec->ctx) ? dec->ctx->ch_layout.nb_channels : 0;
}

void pinnace_audio_decoder_reset(PinnaceAudioDecoder *dec) {
    if (!dec) return;
    if (dec->ctx) {
        avcodec_flush_buffers(dec->ctx);
    }
}

int pinnace_audio_decoder_decode(
    PinnaceAudioDecoder *dec,
    const uint8_t *data,
    size_t len,
    const float **out_pcm,
    size_t *out_samples
) {
    if (!dec || !data || len == 0 || !out_pcm || !out_samples) {
        return -1;
    }

    av_packet_unref(dec->pkt);
    if (av_new_packet(dec->pkt, (int)len) < 0) {
        return -2;
    }
    memcpy(dec->pkt->data, data, len);

    int ret = avcodec_send_packet(dec->ctx, dec->pkt);
    av_packet_unref(dec->pkt);
    if (ret < 0 && ret != AVERROR(EAGAIN)) {
        return ret;
    }

    ret = avcodec_receive_frame(dec->ctx, dec->frame);
    if (ret == AVERROR(EAGAIN) || ret == AVERROR_EOF) {
        return 0;
    }
    if (ret < 0) {
        return ret;
    }

    int in_rate = dec->frame->sample_rate > 0 ? dec->frame->sample_rate : 48000;
    int in_ch = dec->frame->ch_layout.nb_channels > 0 ? dec->frame->ch_layout.nb_channels : 2;
    enum AVSampleFormat in_fmt = (enum AVSampleFormat)dec->frame->format;

    if (!dec->swr || dec->swr_in_rate != in_rate || dec->swr_in_channels != in_ch || dec->swr_in_fmt != in_fmt) {
        swr_free(&dec->swr);
        AVChannelLayout out_layout;
        av_channel_layout_default(&out_layout, 2);
        AVChannelLayout in_layout;
        if (dec->frame->ch_layout.nb_channels > 0) {
            av_channel_layout_copy(&in_layout, &dec->frame->ch_layout);
        } else {
            av_channel_layout_default(&in_layout, 2);
        }

        int swr_ret = swr_alloc_set_opts2(
            &dec->swr,
            &out_layout, AV_SAMPLE_FMT_FLT, 48000,
            &in_layout, in_fmt, in_rate,
            0, NULL
        );
        av_channel_layout_uninit(&out_layout);
        av_channel_layout_uninit(&in_layout);

        if (swr_ret < 0 || !dec->swr || swr_init(dec->swr) < 0) {
            swr_free(&dec->swr);
            av_frame_unref(dec->frame);
            return -5;
        }
        dec->swr_in_rate = in_rate;
        dec->swr_in_channels = in_ch;
        dec->swr_in_fmt = in_fmt;
    }

    int max_out_frames = (int)av_rescale_rnd(
        swr_get_delay(dec->swr, in_rate) + dec->frame->nb_samples,
        48000, in_rate, AV_ROUND_UP
    );
    if (max_out_frames <= 0) {
        av_frame_unref(dec->frame);
        return 0;
    }

    size_t needed_samples = (size_t)max_out_frames * 2;
    if (dec->pcm_cap < needed_samples) {
        float *new_buf = (float *)realloc(dec->pcm_buf, needed_samples * sizeof(float));
        if (!new_buf) {
            av_frame_unref(dec->frame);
            return -6;
        }
        dec->pcm_buf = new_buf;
        dec->pcm_cap = needed_samples;
    }

    uint8_t *out_planes[1] = { (uint8_t *)dec->pcm_buf };
    int out_frames = swr_convert(
        dec->swr,
        out_planes, max_out_frames,
        (const uint8_t **)dec->frame->extended_data, dec->frame->nb_samples
    );
    av_frame_unref(dec->frame);

    if (out_frames < 0) {
        return out_frames;
    }

    *out_pcm = dec->pcm_buf;
    *out_samples = (size_t)out_frames * 2;
    return 1;
}

void pinnace_audio_decoder_free(PinnaceAudioDecoder *dec) {
    if (!dec) return;
    swr_free(&dec->swr);
    avcodec_free_context(&dec->ctx);
    av_packet_free(&dec->pkt);
    av_frame_free(&dec->frame);
    free(dec->pcm_buf);
    free(dec);
}
